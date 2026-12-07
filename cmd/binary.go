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
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"github.com/scanoss/scanoss.go/internal/output"
	"github.com/scanoss/scanoss.go/pkg/binaryscan"
)

// binaryTimeout bounds one identification request, body transfer included: the hashes of a
// large binary make a large request.
const binaryTimeout = 10 * time.Minute

var binaryCmd = &cobra.Command{
	Use:   "binary",
	Short: "Identify open source components in compiled binaries",
	Long: `The binary command identifies the open source components inside compiled binaries.

Operations are subcommands:
  scan  fingerprint ELF files locally and identify their components with the SCANOSS API`,
	RunE: func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
}

var binaryScanCmd = &cobra.Command{
	Use:   "scan <file|dir|image.tar>",
	Short: "Identify the components in ELF binaries",
	Long: `The binary scan command identifies the open source components inside ELF binaries.

The input is an ELF file, a directory (searched recursively), or a container image tarball
(a .tar written by 'docker save'; its layers are applied and the files of the final filesystem
are scanned). Files that are not ELF are skipped.

Each ELF file is reduced on this machine to hashes: code signatures of its functions, hashes
of its strings and of its constant tables. Only those hashes are sent to the SCANOSS API, in
batches; no string and no byte of a binary leaves the machine. The API answers with the
components and versions that hold them. Identity a binary states about itself, such as the
modules in a Go build info, is read locally and reported as metadata, with no request.

Formats:
  json       components the API identified and the local metadata, per file (default)
  cyclonedx  a CycloneDX 1.6 BOM: one component per purl and version, with the files it was
             found in as evidence occurrences. A component whose version the evidence does
             not single out has no version and lists the candidates in the
             scanoss:candidate_versions property.

Examples:
  # A single executable
  scanoss-cli binary scan ./bin/server --api-key $SCANOSS_API_KEY

  # A directory tree, written to a file
  scanoss-cli binary scan ./firmware-root -o binaries.json

  # A container image, as a CycloneDX BOM
  docker save myapp:latest -o myapp.tar
  scanoss-cli binary scan myapp.tar --format cyclonedx -o myapp-binaries.cdx.json`,
	Args: cobra.ExactArgs(1),
	RunE: runBinaryScan,
}

func init() {
	rootCmd.AddCommand(binaryCmd)
	binaryCmd.AddCommand(binaryScanCmd)
	addAPIFlags(binaryCmd)
	fs := binaryScanCmd.Flags()
	fs.StringP("format", "f", binaryscan.FormatJSON, "Result output format: json, cyclonedx")
	fs.Int("batch-size", binaryscan.DefaultBatchSize, "Most files identified in one API request")
}

func runBinaryScan(cmd *cobra.Command, args []string) error {
	format, _ := cmd.Flags().GetString("format")
	if format != binaryscan.FormatJSON && format != binaryscan.FormatCycloneDX {
		return usageError(cmd, "unsupported --format %q for binary scan (want json or cyclonedx)", format)
	}
	batchSize, _ := cmd.Flags().GetInt("batch-size")
	if batchSize < 1 {
		return usageError(cmd, "--batch-size must be at least 1")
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
	col, err := binaryscan.Collect(args[0])
	if err != nil {
		return err
	}
	infof("ELF files: %d (skipped: %d)", len(col.Artifacts), col.Skipped)
	report, err := binaryscan.Identify(ctx, client, col, batchSize)
	if err != nil {
		return err
	}
	project := args[0]
	if abs, err := filepath.Abs(args[0]); err == nil {
		project = filepath.Base(abs)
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
	defer func() { _ = w.Close() }()
	return w.Write(out + "\n")
}
