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

package cmd

import (
	"errors"
	"net/http"
	"time"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/spf13/cobra"

	"github.com/scanoss/scanoss.go/internal/cliconfig"
	"github.com/scanoss/scanoss.go/internal/output"
	"github.com/scanoss/scanoss.go/pkg/binaryscan"
	"github.com/scanoss/scanoss.go/pkg/scanoss"
)

// binaryTimeout bounds one identification request, body transfer included: the hashes of a
// large binary make a large request.
const binaryTimeout = 10 * time.Minute

var binaryCmd = &cobra.Command{
	Use:    "binary",
	Hidden: true,
	Short:  "Identify open source components in compiled binaries (experimental)",
	Long: `The binary command identifies the open source components inside compiled binaries.
This command is experimental (hidden from root help) until binary scanning is generally available.

Operations are subcommands:
  scan  fingerprint ELF, PE and Mach-O files locally and identify their components with the SCANOSS API`,
	RunE: func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
}

var binaryScanCmd = &cobra.Command{
	Use:   "scan <file|dir|image.tar|image-ref>",
	Short: "Identify the components in ELF, PE and Mach-O binaries",
	Long: `The binary scan command identifies the open source components inside ELF, Windows PE and macOS Mach-O binaries.

The input is an ELF, PE, Mach-O, .jar/.war/.ear or .asar file, a directory (searched recursively), a container image tarball
(a .tar written by 'docker save'), or a container image reference pulled from its registry
(nginx:1.27, ghcr.io/owner/image:tag, docker://nginx:latest, oci://registry/repo@sha256:...).
Of an image, the layers are applied and the files of the final filesystem are scanned. Files
that are not a supported binary or archive format are skipped.

An existing local path always wins. An argument is pulled only when no file or directory has
that name and it is plainly an image: a docker:// or oci:// prefix, or a tag or digest. Any
other argument is a path and is never pulled: write docker://nginx or nginx:latest, not nginx.
The pull goes to the image's registry, never to the SCANOSS API, with the credentials of your
Docker config and credential helpers ('docker login'); --proxy and --ca-cert apply to it too,
--ignore-cert-errors does not. For a multi-platform image, --platform picks the image
(default linux/amd64; code signatures are also computed for linux/arm64). The image reference is not sent to the SCANOSS API.

Each file is reduced on this machine to hashes: code signatures of its functions (ELF x86-64
and AArch64, Windows PE x86-64, and macOS Mach-O x86-64/arm64), hashes of its strings and of
its constant tables (PE and Mach-O are read from their data sections with the same rules as ELF). The SCANOSS API receives a temporary ID per file,
the hashes and any candidate version tokens in plain text (for example 3.0.13) paired
with hashes of their prefixes. File paths and binary files stay local. The CLI also reads
local package metadata from Go build info, Rust Cargo registry paths, Java archives
(.jar/.war/.ear, including nested JARs via Maven pom.properties), Electron .asar archives
(node_modules package.json), and PyInstaller bundles (dist-info/egg-info metadata and
embedded native libraries).

With --crypto-reachability (JSON only), also send each distinct confirmed native component
PURL and exact version returned by the API to request component-level crypto traces through
mined dependencies (not proof the binary invokes them). Pass --include-metadata-crypto as
well to explicitly opt into sending exact local metadata PURLs (Go build info, Cargo, Maven,
PyPI, npm), which may include private module names or internal hostnames. Incomplete lookups
produce a report and a nonzero exit; skipped detections are counted.

Formats:
  json       components the API identified and the local metadata, per file (default)
  cyclonedx  a CycloneDX 1.6 BOM: one component per purl and version, with the files it was
             found in as evidence occurrences. A component whose version the evidence does
             not single out has no version. Each occurrence records its own evidence.

Examples:
  # A single executable
  scanoss-cli binary scan ./bin/server --api-key $SCANOSS_API_KEY

  # Crypto traces for confirmed components and their dependencies
  scanoss-cli binary scan ./bin/server --crypto-reachability

  # A directory tree, written to a file
  scanoss-cli binary scan ./firmware-root -o binaries.json

  # A container image, as a CycloneDX BOM
  docker save myapp:latest -o myapp.tar
  scanoss-cli binary scan myapp.tar --format cyclonedx -o myapp-binaries.cdx.json

  # An image from a registry, not pulled locally
  scanoss-cli binary scan ghcr.io/owner/image:tag
  scanoss-cli binary scan docker://nginx:latest --platform linux/arm64`,
	Args: cobra.ExactArgs(1),
	RunE: runBinaryScan,
}

func init() {
	rootCmd.AddCommand(binaryCmd)
	binaryCmd.AddCommand(binaryScanCmd)
	addAPIFlags(binaryCmd)
	fs := binaryScanCmd.Flags()
	fs.StringP("format", "f", binaryscan.FormatJSON, "Result output format: json, cyclonedx")
	fs.Bool("crypto-reachability", false, "Request transitive crypto traces for exact native component versions (JSON only)")
	fs.Bool("include-metadata-crypto", false, "Also send exact local metadata PURLs (Go, Cargo, Maven, PyPI, npm) with --crypto-reachability")
	fs.Int("batch-size", binaryscan.DefaultBatchSize, "Most files identified in one API request")
	fs.String("platform", binaryscan.DefaultPlatform, "Platform pulled from a multi-platform image reference (os/arch[/variant])")
}

func runBinaryScan(cmd *cobra.Command, args []string) error {
	format, _ := cmd.Flags().GetString("format")
	if format != binaryscan.FormatJSON && format != binaryscan.FormatCycloneDX {
		return usageError(cmd, "unsupported --format %q for binary scan (want json or cyclonedx)", format)
	}
	crypto, _ := cmd.Flags().GetBool("crypto-reachability")
	includeMetaCrypto, _ := cmd.Flags().GetBool("include-metadata-crypto")
	if includeMetaCrypto && !crypto {
		return usageError(cmd, "--include-metadata-crypto requires --crypto-reachability")
	}
	if crypto && format != binaryscan.FormatJSON {
		return usageError(cmd, "--crypto-reachability requires --format json")
	}
	batchSize, _ := cmd.Flags().GetInt("batch-size")
	if batchSize < 1 {
		return usageError(cmd, "--batch-size must be at least 1")
	}
	platformFlag, _ := cmd.Flags().GetString("platform")
	platform, err := binaryscan.ParsePlatform(platformFlag)
	if err != nil {
		return usageError(cmd, "invalid --platform %q (want os/arch[/variant], such as %s)", platformFlag, binaryscan.DefaultPlatform)
	}
	api, err := apiConfig(cmd)
	if err != nil {
		return err
	}
	if api.Timeout == 0 {
		api.Timeout = binaryTimeout
	}
	client, err := binaryscan.NewClient(api)
	if err != nil {
		return err
	}

	ctx, cancel := createCancellableContext()
	defer cancel()
	col, project, err := binaryscan.CollectInput(ctx, args[0], pullOptions(cmd, platform))
	if err != nil {
		return err
	}
	infof("Binary files: %d (skipped: %d)", len(col.Artifacts), col.Skipped)
	report, err := binaryscan.Identify(ctx, client, col, batchSize)
	if err != nil {
		return err
	}
	if crypto {
		if err := client.EnrichCryptoWithOptions(ctx, report, binaryscan.CryptoOptions{IncludeMetadata: includeMetaCrypto}); err != nil {
			return err
		}
		cr := report.CryptoReachability
		if len(cr.Results) == 0 {
			warnf("No eligible crypto lookups (%d detections skipped); cryptography is unknown", cr.SkippedDetections)
		} else if cr.SkippedDetections > 0 {
			warnf("Crypto lookup skipped for %d detections without a confirmed release on an untruncated artifact", cr.SkippedDetections)
		}
	}
	out, err := binaryscan.Render(report, format, project)
	if err != nil {
		return err
	}
	outputFile, _ := cmd.Flags().GetString("output")
	w, err := output.NewWriter(outputFile)
	if err != nil {
		return err
	}
	if err := errors.Join(w.Write(out+"\n"), w.Close()); err != nil {
		return err
	}
	if crypto && report.CryptoReachability.Incomplete() {
		return errors.New("crypto reachability incomplete: see crypto_reachability.results in the report")
	}
	return nil
}

// pullOptions are the registry settings of an image reference: the platform, and the proxy
// and CA of the API transport. The API URL and key are not part of them: the pull goes to the
// image's registry, with the user's registry credentials. --ignore-cert-errors is not either:
// it is a choice about the SCANOSS endpoint, and it must not send registry credentials to an
// unverified server or let one substitute the image that is scanned.
func pullOptions(cmd *cobra.Command, platform v1.Platform) binaryscan.PullOptions {
	insecure, _ := cmd.Flags().GetBool("ignore-cert-errors")
	return binaryscan.PullOptions{
		Platform: platform,
		// Built only when a pull starts: a local input never reads the CA file, which
		// apiConfig leaves unread under --ignore-cert-errors.
		NewTransport: func() (http.RoundTripper, error) {
			// Resolved again rather than taken from apiConfig, which drops the CA file when
			// --ignore-cert-errors is set: the registry keeps verifying, so it still needs it.
			transport, err := cliconfig.ResolveTransport(cmd.Flags())
			if err != nil {
				return nil, err
			}
			hc, err := scanoss.NewHTTPClient(scanoss.Config{Proxy: transport.Proxy, CACertFile: transport.CACertFile})
			if err != nil {
				return nil, err
			}
			return hc.Transport, nil // nil without proxy or CA: go-containerregistry's default
		},
		OnPull: func(ref, platform string) {
			if insecure {
				warnf("--ignore-cert-errors applies to the SCANOSS API only; the registry's certificate is verified against the system pool and --ca-cert")
			}
			infof("Pulling %s (%s) from its registry", ref, platform)
		},
	}
}
