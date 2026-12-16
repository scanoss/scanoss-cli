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
	"path"
	"regexp"
	"strings"

	"github.com/package-url/packageurl-go"
)

// Package registries a launcher installs from.
const (
	ecosystemNPM    = "npm"
	ecosystemPyPI   = "pypi"
	ecosystemDocker = "docker"
)

// launch is the package a launch command runs.
type launch struct {
	ecosystem string
	name      string // npm "@scope/pkg", pypi "pkg", docker "[registry/]repo"
	version   string // exact version, or "" when the launcher resolves one at run time
}

var (
	npmLaunchers       = map[string]bool{"npx": true, "bunx": true, "pnpx": true}
	containerLaunchers = map[string]bool{"docker": true, "podman": true}
	// Options of npx, uvx and pipx run that take a value, so the value is not the package.
	launcherValueFlags = map[string]bool{
		"--with": true, "-w": true, "--python": true, "--index": true, "--index-url": true,
		"--pip-args": true, "--call": true, "-c": true, "--node-options": true,
	}
	// docker/podman run options that take a value, so the value is not the image.
	containerValueFlags = map[string]bool{
		"-e": true, "--env": true, "--env-file": true, "-v": true, "--volume": true, "--name": true,
		"-p": true, "--publish": true, "--network": true, "--net": true, "--mount": true, "-w": true,
		"--workdir": true, "-u": true, "--user": true, "--entrypoint": true, "--platform": true,
		"-l": true, "--label": true, "-h": true, "--hostname": true, "--add-host": true,
		"--cpus": true, "-m": true, "--memory": true, "--pull": true,
	}
)

var (
	npmName = regexp.MustCompile(`(?i)^(@[a-z0-9][\w.~-]*/)?[a-z0-9][\w.~-]*$`)
	pypiReq = regexp.MustCompile(`(?i)^([a-z0-9][\w.-]*)(\[[\w,-]+\])?\s*(?:(?:==|@)\s*([\w.+!-]+)|[<>=!~][^;]*)?$`)
	// Exact versions only: a range (^1.2, >=0.6) or a moving tag (latest) is resolved at run time.
	npmExact    = regexp.MustCompile(`^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$`)
	pypiExact   = regexp.MustCompile(`(?i)^(?:\d+!)?\d+(?:\.\d+)*(?:(?:a|b|rc)\d+)?(?:\.post\d+)?(?:\.dev\d+)?(?:\+[a-z0-9]+(?:\.[a-z0-9]+)*)?$`)
	dockerExact = regexp.MustCompile(`^v?\d+(?:\.\d+)*(?:[-+_][\w.-]+)?$`)
	digest      = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	imageRepo   = regexp.MustCompile(`^[a-z0-9][a-z0-9._/-]*$`)
	imageTag    = regexp.MustCompile(`^\w[\w.-]{0,127}$`)
	pypiSep     = regexp.MustCompile(`[-_.]+`)
)

// launcherName is the program a command runs, without its directory or Windows extension.
func launcherName(command string) string {
	name := strings.ToLower(path.Base(strings.ReplaceAll(command, `\`, "/")))
	// A command line left whole names its program first; what follows may be a credential.
	if words := strings.Fields(name); len(words) > 1 {
		name = words[0]
	}
	for _, ext := range []string{".exe", ".cmd", ".bat"} {
		name = strings.TrimSuffix(name, ext)
	}
	return name
}

// launchedPackage returns the registry package a launch command runs, if it names one. Only the
// launcher's own options are read: from the package on, arguments belong to the server.
func launchedPackage(launcher string, args []string) (launch, bool) {
	if (launcher == "npm" || launcher == "pnpm" || launcher == "yarn") && len(args) > 0 && (args[0] == "exec" || args[0] == "dlx" || args[0] == "x") {
		launcher, args = "npx", args[1:]
	}
	switch {
	case npmLaunchers[launcher]:
		return registryPackage(ecosystemNPM, args, "--package", "-p")
	case launcher == "uvx":
		return registryPackage(ecosystemPyPI, args, "--from")
	case launcher == "pipx" && len(args) > 0 && args[0] == "run":
		return registryPackage(ecosystemPyPI, args[1:], "--spec")
	case containerLaunchers[launcher]:
		return containerImage(args)
	}
	return launch{}, false
}

// registryPackage reads the package of an npx, uvx or pipx run command. A selector flag names the
// package outright; otherwise it is the first positional argument.
func registryPackage(ecosystem string, args []string, selectors ...string) (launch, bool) {
	isSelector := func(a string) bool {
		for _, s := range selectors {
			if a == s {
				return true
			}
		}
		return false
	}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--":
			return launch{}, false
		case isSelector(arg):
			if i+1 >= len(args) {
				return launch{}, false
			}
			return splitSpec(ecosystem, args[i+1])
		case strings.HasPrefix(arg, "--") && strings.Contains(arg, "="):
			flag, value, _ := strings.Cut(arg, "=")
			if isSelector(flag) {
				return splitSpec(ecosystem, value)
			}
		case launcherValueFlags[arg] || (ecosystem == ecosystemPyPI && arg == "-p"):
			i++ // uvx -p is --python
		case strings.HasPrefix(arg, "-"):
		default:
			return splitSpec(ecosystem, arg)
		}
	}
	return launch{}, false
}

// splitSpec splits a registry spec (pkg@1.2.3, @scope/pkg@1.2.3, pkg==1.2, pkg>=1) into its name
// and exact version. A URL, path or archive is not a registry package and gives none.
func splitSpec(ecosystem, spec string) (launch, bool) {
	lower := strings.ToLower(spec)
	if spec == "" || strings.Contains(spec, "://") || strings.ContainsAny(spec[:1], `./~\`) {
		return launch{}, false
	}
	for _, ext := range []string{".tgz", ".tar.gz", ".tar", ".zip", ".whl", ".tar.bz2", ".git"} {
		if strings.HasSuffix(lower, ext) {
			return launch{}, false
		}
	}
	if ecosystem == ecosystemPyPI {
		m := pypiReq.FindStringSubmatch(spec)
		if m == nil {
			return launch{}, false
		}
		return launch{ecosystem: ecosystem, name: m[1], version: exact(pypiExact, m[3])}, true
	}
	name, version := spec, ""
	if at := strings.LastIndex(spec, "@"); at > 0 {
		name, version = spec[:at], spec[at+1:]
	}
	// pkg@file:../x, pkg@github:o/r and pkg@npm:other are not this registry package.
	if !npmName.MatchString(name) || strings.ContainsAny(version, ":/") {
		return launch{}, false
	}
	return launch{ecosystem: ecosystem, name: name, version: exact(npmExact, version)}, true
}

func exact(pattern *regexp.Regexp, version string) string {
	if pattern.MatchString(version) {
		return version
	}
	return ""
}

// containerImage reads the image of a docker or podman run command.
func containerImage(args []string) (launch, bool) {
	if len(args) == 0 || args[0] != "run" {
		return launch{}, false
	}
	for i := 1; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--":
			if i+1 < len(args) {
				return splitImage(args[i+1])
			}
			return launch{}, false
		case containerValueFlags[arg]:
			i++
		case strings.HasPrefix(arg, "-"):
		default:
			return splitImage(arg)
		}
	}
	return launch{}, false
}

// splitImage splits repo[:tag][@sha256:...] into the repository and its exact version: the digest,
// else a release-like tag. A colon before the last slash is a registry port, not a tag.
func splitImage(ref string) (launch, bool) {
	ref, dig, hasDigest := strings.Cut(ref, "@")
	if hasDigest && !digest.MatchString(dig) {
		return launch{}, false
	}
	tag := ""
	if colon := strings.LastIndex(ref, ":"); colon > strings.LastIndex(ref, "/") {
		ref, tag = ref[:colon], ref[colon+1:]
		if !imageTag.MatchString(tag) {
			return launch{}, false
		}
	}
	registry, repo := splitRegistry(ref)
	if repo == "" || !imageRepo.MatchString(repo) {
		return launch{}, false
	}
	name := repo
	if registry != "" {
		name = registry + "/" + repo
	}
	version := dig
	if version == "" {
		version = exact(dockerExact, tag)
	}
	return launch{ecosystem: ecosystemDocker, name: name, version: version}, true
}

// splitRegistry splits a host (ghcr.io, localhost:5000) off an image reference.
func splitRegistry(ref string) (registry, repo string) {
	first, rest, ok := strings.Cut(ref, "/")
	if ok && (strings.ContainsAny(first, ".:") || first == "localhost") {
		return first, rest
	}
	return "", ref
}

// purl renders the package as a package URL. A scoped npm name keeps its scope as the namespace,
// which the purl encodes as %40scope, the form the SCANOSS API stores.
func (l launch) purl() string {
	var namespace, name string
	var qualifiers packageurl.Qualifiers
	switch l.ecosystem {
	case ecosystemNPM:
		name = l.name
		if scope, rest, ok := strings.Cut(l.name, "/"); ok {
			namespace, name = scope, rest
		}
	case ecosystemPyPI:
		name = strings.ToLower(pypiSep.ReplaceAllString(l.name, "-"))
	case ecosystemDocker:
		registry, repo := splitRegistry(l.name)
		if registry != "" {
			qualifiers = packageurl.QualifiersFromMap(map[string]string{"repository_url": registry})
		}
		if i := strings.LastIndex(repo, "/"); i >= 0 {
			namespace, name = repo[:i], repo[i+1:]
		} else {
			name = repo
		}
	}
	return packageurl.NewPackageURL(l.ecosystem, namespace, name, l.version, qualifiers, "").ToString()
}
