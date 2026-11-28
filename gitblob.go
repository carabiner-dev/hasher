// SPDX-FileCopyrightText: Copyright 2025 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package hasher

import (
	"bytes"
	"crypto/sha1" //nolint:gosec // Git names its objects with sha1
	"crypto/sha256"
	"fmt"
	"hash"
	"io"
	"os"
	"strings"
)

// gitBlob computes the name git gives to a blob holding the data written to
// it, what `git hash-object` prints: the hash of the data preceded by a
// header stating its size. The hash is SHA-1, or SHA-256 for repositories
// created with the sha256 object format.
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

	// newHash creates the hash of the object format.
	newHash func() hash.Hash
}

// gitObjectHash returns the function creating the hash git names objects
// with: SHA-1, or SHA-256 in the sha256 object format.
func gitObjectHash(useSHA256 bool) func() hash.Hash {
	if useSHA256 {
		return sha256.New
	}
	return sha1.New
}

// newGitBlob returns a SHA-1 gitBlob hash for data of unknown size. It is
// the entry of the algorithm table.
func newGitBlob() hash.Hash {
	return newUnsizedGitBlob(gitObjectHash(false))
}

// newUnsizedGitBlob returns a gitBlob hash for data of unknown size, which
// is kept until the sum is asked for.
func newUnsizedGitBlob(newHash func() hash.Hash) hash.Hash {
	return &gitBlob{newHash: newHash}
}

// newSizedGitBlob returns a gitBlob hash for data of a known size, which is
// hashed as it is written without keeping it.
func newSizedGitBlob(newHash func() hash.Hash, size int64) hash.Hash {
	g := &gitBlob{sized: true, size: size, newHash: newHash}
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
	h := g.newHash()
	gitBlobHeader(h, int64(g.data.Len()))
	h.Write(g.data.Bytes())
	return h.Sum(b)
}

func (g *gitBlob) Reset() {
	g.data.Reset()
	if g.sized {
		g.sum = g.newHash()
		gitBlobHeader(g.sum, g.size)
	}
}

func (g *gitBlob) Size() int      { return g.newHash().Size() }
func (g *gitBlob) BlockSize() int { return g.newHash().BlockSize() }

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
