// SPDX-FileCopyrightText: Copyright 2025 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package hasher

import (
	"bytes"
	"crypto/sha1" //nolint:gosec // Git names its objects with sha1
	"fmt"
	"hash"
	"io"
	"os"
	"strings"
)

// gitBlob computes the name git gives to a blob holding the data written to
// it, what `git hash-object` prints: the SHA-1 of the data preceded by a
// header stating its size.
//
// The size goes first, so the data cannot be hashed as it arrives unless its
// size is known beforehand. When it is not, the data is kept in memory until
// the sum is asked for.
type gitBlob struct {
	// sized is true when the header was written when creating the hash.
	sized bool
	size  int64
	sum   hash.Hash
	data  bytes.Buffer
}

// newGitBlob returns a gitBlob hash for data of unknown size.
func newGitBlob() hash.Hash {
	return &gitBlob{}
}

// newSizedGitBlob returns a gitBlob hash for data of a known size, which is
// hashed as it is written without keeping it.
func newSizedGitBlob(size int64) hash.Hash {
	g := &gitBlob{sized: true, size: size}
	g.Reset()
	return g
}

func gitBlobHeader(w io.Writer, size int64) {
	fmt.Fprintf(w, "blob %d\x00", size) //nolint:errcheck // Hashes never fail to write
}

func (g *gitBlob) Write(p []byte) (int, error) {
	if g.sized {
		return g.sum.Write(p)
	}
	return g.data.Write(p)
}

// Sum appends the name of the blob to b. A hash created for a size only
// names the data when that much of it was written.
func (g *gitBlob) Sum(b []byte) []byte {
	if g.sized {
		return g.sum.Sum(b)
	}
	h := sha1.New() //nolint:gosec // Git names its objects with sha1
	gitBlobHeader(h, int64(g.data.Len()))
	h.Write(g.data.Bytes())
	return h.Sum(b)
}

func (g *gitBlob) Reset() {
	g.data.Reset()
	if g.sized {
		g.sum = sha1.New() //nolint:gosec // Git names its objects with sha1
		gitBlobHeader(g.sum, g.size)
	}
}

func (g *gitBlob) Size() int      { return sha1.Size }
func (g *gitBlob) BlockSize() int { return sha1.BlockSize }

// readerSize returns the number of bytes left to read from r when it can be
// known without reading it: for regular files and for the readers of data
// held in memory.
func readerSize(r io.Reader) (int64, bool) {
	switch v := r.(type) {
	case *bytes.Reader:
		return int64(v.Len()), true
	case *bytes.Buffer:
		return int64(v.Len()), true
	case *strings.Reader:
		return int64(v.Len()), true
	case *os.File:
		info, err := v.Stat()
		if err != nil || !info.Mode().IsRegular() {
			return 0, false
		}
		pos, err := v.Seek(0, io.SeekCurrent)
		if err != nil || pos > info.Size() {
			return 0, false
		}
		return info.Size() - pos, true
	}
	return 0, false
}
