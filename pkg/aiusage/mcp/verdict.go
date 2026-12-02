// SPDX-License-Identifier: MIT
/*
 * Copyright (c) 2026, SCANOSS
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */

package mcp

import (
	"context"
	"errors"
	"sort"
	"strings"

	"github.com/package-url/packageurl-go"
	scanossapi "github.com/scanoss/scanoss.api-sdk"

	"github.com/scanoss/scanoss.go/pkg/scanoss"
)

// Verdict statuses of an MCP server.
const (
	StatusMalicious  = "malicious"
	StatusVulnerable = "vulnerable"
	StatusClean      = "clean"
	StatusUnknown    = "unknown"
	// StatusUnpinned is a package without a version and no MAL-* advisory: not known malicious,
	// but whatever version is latest runs, and its advisories cannot be told apart.
	StatusUnpinned = "unpinned"
)

// VerdictSource names where verdicts come from.
const VerdictSource = "vulnerabilities-api"

// Verdict is what the vulnerabilities API says about the package a server launches.
type Verdict struct {
	Status string
	// IDs are the advisories behind a malicious or vulnerable status, e.g. MAL-2025-47604.
	IDs []string
}

// Info codes that mean the API could not resolve the component, so no advisory is not "clean".
var unresolved = map[string]bool{
	string(scanossapi.InfoCodeCOMPONENTNOTFOUND): true,
	string(scanossapi.InfoCodeINVALIDPURL):       true,
	string(scanossapi.InfoCodeRESOLVEFAILED):     true,
	string(scanossapi.InfoCodeVERSIONNOTFOUND):   true,
}

// Checkable counts the servers whose package the vulnerabilities API can be asked about.
func Checkable(servers []Server) int {
	n := 0
	for _, s := range servers {
		if _, ok := component(s); ok {
			n++
		}
	}
	return n
}

// Judge looks up every server's package in one batched call and returns a verdict per server, in
// order. A server with no package is unknown. When the lookup fails every server is unknown and
// the error is returned for the caller to report.
func Judge(ctx context.Context, api scanoss.VulnerabilityAPI, servers []Server) ([]Verdict, error) {
	out := make([]Verdict, len(servers))
	for i := range out {
		out[i] = Verdict{Status: StatusUnknown}
	}
	var comps []scanoss.Component
	seen := map[scanoss.Component]bool{}
	for _, s := range servers {
		if c, ok := component(s); ok && !seen[c] {
			seen[c] = true
			comps = append(comps, c)
		}
	}
	if len(comps) == 0 {
		return out, nil
	}
	if api == nil {
		return out, errors.New("no vulnerabilities client")
	}
	res, err := api.Components(ctx, comps)
	if err != nil {
		return out, err
	}
	byPurl := map[string][]scanossapi.ComponentVulnerabilityInfo{}
	for _, info := range res.Components {
		if info.Purl == nil {
			continue
		}
		base, version := splitPurl(*info.Purl)
		if version != "" && (info.Requirement == nil || *info.Requirement == "") {
			info.Requirement = &version
		}
		byPurl[base] = append(byPurl[base], info)
	}
	for i, s := range servers {
		c, ok := component(s)
		if !ok {
			continue
		}
		if info, found := pick(byPurl[c.Purl], c.Requirement); found {
			out[i] = judge(info, s.Pinned)
		}
	}
	return out, nil
}

// component is the lookup for a server: the package without its version, and the exact version
// as the requirement. Only npm and PyPI packages are looked up: OSV has no Docker advisories, so
// an image with none would read as clean.
func component(s Server) (scanoss.Component, bool) {
	if s.pkg.ecosystem != ecosystemNPM && s.pkg.ecosystem != ecosystemPyPI {
		return scanoss.Component{}, false
	}
	base, _ := splitPurl(s.Package)
	return scanoss.Component{Purl: base, Requirement: s.pkg.version}, true
}

// splitPurl returns a purl without its version, in canonical form, and the version.
func splitPurl(s string) (string, string) {
	p, err := packageurl.FromString(s)
	if err != nil {
		return s, ""
	}
	version := p.Version
	p.Version = ""
	return p.ToString(), version
}

// pick returns the answer for one requirement among the answers for a purl.
func pick(infos []scanossapi.ComponentVulnerabilityInfo, requirement string) (scanossapi.ComponentVulnerabilityInfo, bool) {
	if len(infos) == 1 {
		return infos[0], true
	}
	for _, info := range infos {
		if deref(info.Requirement) == requirement {
			return info, true
		}
	}
	return scanossapi.ComponentVulnerabilityInfo{}, false
}

// judge maps the advisories of one package to a verdict.
func judge(info scanossapi.ComponentVulnerabilityInfo, pinned bool) Verdict {
	code := deref(info.InfoCode)
	// Unpinned, the API returns every historical advisory of the package, so only MAL-* counts.
	versionKnown := pinned && code != string(scanossapi.InfoCodeREQUIREMENTNOTMET)
	var mal, other []string
	if info.Vulnerabilities != nil {
		for _, v := range *info.Vulnerabilities {
			id := deref(v.Id)
			if id == "" {
				id = deref(v.Cve)
			}
			if id == "" {
				continue
			}
			if strings.HasPrefix(strings.ToUpper(id), "MAL-") {
				mal = append(mal, id)
			} else {
				other = append(other, id)
			}
		}
	}
	switch {
	case len(mal) > 0:
		return Verdict{Status: StatusMalicious, IDs: uniqueSorted(mal)}
	case len(other) > 0 && versionKnown:
		return Verdict{Status: StatusVulnerable, IDs: uniqueSorted(other)}
	case unresolved[code] || (pinned && !versionKnown):
		return Verdict{Status: StatusUnknown}
	case !pinned:
		return Verdict{Status: StatusUnpinned}
	}
	return Verdict{Status: StatusClean}
}

func uniqueSorted(ids []string) []string {
	sort.Strings(ids)
	out := ids[:0]
	for i, id := range ids {
		if i == 0 || id != ids[i-1] {
			out = append(out, id)
		}
	}
	return out
}

func deref[T ~string](p *T) string {
	if p == nil {
		return ""
	}
	return string(*p)
}
