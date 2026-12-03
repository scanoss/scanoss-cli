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

package scanoss

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// tinyWFP builds a WFP of n small file records, the shape a scan of many small files sends.
func tinyWFP(n int) string {
	var sb strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&sb, "file=%032x,42,src/f%d.c\n4=0a1b2c3d\n", i, i)
	}
	return sb.String()
}

// fileCapServer fakes api.scanoss.com: the gateway counts "file=" in each block, as
// scanoss/gateway's parser does, and answers 413 with its JSON body when the count is over
// maxFiles; the API reassembles accepted blocks by their Content-Range offset.
type fileCapServer struct {
	maxFiles     int
	rejectAlways bool

	mu       sync.Mutex
	accepted []string
	rejected int
	wfp      []byte
	scanID   string
}

func (f *fileCapServer) client(t *testing.T) *Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if r.Method != http.MethodPost {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"scan_id": f.scanID, "status": "completed", "phase": "done",
				"phase_done": 1, "phase_total": 1,
				"result": json.RawMessage(`{"files":[],"components":{}}`),
			})
			return
		}
		f.scanID = r.Header.Get("X-Scan-Id")
		body, _ := io.ReadAll(r.Body)
		if n := strings.Count(string(body), "file="); f.rejectAlways || n > f.maxFiles {
			f.rejected++
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error": "WFP too large", "strategy": "fixed_window",
				"max_files": f.maxFiles, "file_count": n,
				"message": "split the scan into smaller batches",
			})
			return
		}
		var off, end, total int
		if _, err := fmt.Sscanf(r.Header.Get("Content-Range"), "bytes %d-%d/%d", &off, &end, &total); err != nil {
			http.Error(w, "invalid Content-Range", http.StatusBadRequest)
			return
		}
		if f.wfp == nil {
			f.wfp = make([]byte, total)
		}
		copy(f.wfp[off:], body)
		f.accepted = append(f.accepted, string(body))
		w.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(srv.Close)
	return mustNew(t, Config{APIURL: srv.URL, RetryBackoffBase: time.Millisecond})
}

func (f *fileCapServer) scan(t *testing.T, wfp string, opts ...ScanOption) error {
	t.Helper()
	opts = append(opts, WithPollInterval(10*time.Millisecond))
	_, err := f.client(t).Scan.WFP(context.Background(), []byte(wfp), opts...)
	return err
}

// assertBlocks checks the accepted blocks reassemble into wfp, that each starts on a record
// unless it continues a record too large for one block, and that each holds at most
// maxFiles records and maxBytes bytes.
func (f *fileCapServer) assertBlocks(t *testing.T, wfp string, maxFiles, maxBytes int) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if string(f.wfp) != wfp {
		t.Fatalf("the server reassembled a different WFP (%d bytes, want %d)", len(f.wfp), len(wfp))
	}
	for _, b := range f.accepted {
		if n := strings.Count(b, "file="); n > maxFiles {
			t.Errorf("a block carries %d files, over %d", n, maxFiles)
		}
		if len(b) > maxBytes {
			t.Errorf("a block is %d bytes, over %d", len(b), maxBytes)
		}
	}
}

// The incident: a 1 MiB block of small files carried 181 records and api.scanoss.com refused
// it, failing every scan of a project with many small files.
func TestScanBlocksCarryAtMostDefaultChunkFiles(t *testing.T) {
	wfp := tinyWFP(300)
	f := &fileCapServer{maxFiles: DefaultScanChunkFiles}
	if err := f.scan(t, wfp); err != nil {
		t.Fatalf("scan of 300 small files failed: %v", err)
	}
	f.assertBlocks(t, wfp, DefaultScanChunkFiles, DefaultScanChunkBytes)
	if f.rejected != 0 {
		t.Errorf("%d blocks were refused; the default limit must already fit the server", f.rejected)
	}
	for _, b := range f.accepted {
		if !strings.HasPrefix(b, "file=") {
			t.Errorf("a block starts mid-record: %.20q", b)
		}
	}
}

func TestScanWithChunkFiles(t *testing.T) {
	wfp := tinyWFP(300)
	f := &fileCapServer{maxFiles: 1000}
	if err := f.scan(t, wfp, WithChunkFiles(40)); err != nil {
		t.Fatal(err)
	}
	f.assertBlocks(t, wfp, 40, DefaultScanChunkBytes)
	if got := len(f.accepted); got != 8 {
		t.Errorf("blocks = %d, want 8 (300 files at 40 a block)", got)
	}
}

func TestScanBlocksHonourChunkBytes(t *testing.T) {
	wfp := tinyWFP(300)
	f := &fileCapServer{maxFiles: 1000}
	if err := f.scan(t, wfp, WithChunkBytes(200)); err != nil {
		t.Fatal(err)
	}
	f.assertBlocks(t, wfp, DefaultScanChunkFiles, 200)
	for _, b := range f.accepted {
		if !strings.HasPrefix(b, "file=") {
			t.Errorf("a block starts mid-record: %.20q", b)
		}
	}
}

// A record larger than a block is cut by bytes, as every block was before records were
// counted; the records around it still start their own blocks.
func TestScanRecordLargerThanChunkBytes(t *testing.T) {
	big := "file=" + strings.Repeat("f", 32) + ",9000,src/big.c\n" + strings.Repeat("4=0a1b2c3d\n", 500)
	wfp := tinyWFP(2) + big + tinyWFP(2)
	f := &fileCapServer{maxFiles: 1000}
	if err := f.scan(t, wfp, WithChunkBytes(1024)); err != nil {
		t.Fatal(err)
	}
	f.assertBlocks(t, wfp, DefaultScanChunkFiles, 1024)
	if got, want := len(f.accepted), 2+(len(big)+1023)/1024; got != want {
		t.Errorf("blocks = %d, want %d", got, want)
	}
}

func TestScanWFPWithoutRecordsHonoursChunkBytes(t *testing.T) {
	wfp := strings.Repeat("x", 2500)
	f := &fileCapServer{maxFiles: 1000}
	if err := f.scan(t, wfp, WithChunkBytes(1000)); err != nil {
		t.Fatal(err)
	}
	f.assertBlocks(t, wfp, 0, 1000)
	if got := len(f.accepted); got != 3 {
		t.Errorf("blocks = %d, want 3", got)
	}
}
