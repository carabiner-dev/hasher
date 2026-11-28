// SPDX-FileCopyrightText: Copyright 2025 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package hasher

import (
	"bytes"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	intoto "github.com/in-toto/attestation/go/v1"
	"github.com/stretchr/testify/require"
)

// The expected values of these tests are what `git hash-object` prints for
// the same data.
func TestGitBlob(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("line of text\n", 5000)
	gitBlobOpt := WithAlgorithms([]intoto.HashAlgorithm{intoto.AlgorithmGitBlob})

	for _, tc := range []struct {
		name   string
		data   string
		expect string
	}{
		{"short", "abc", "f2ba8f84ab5c1bce84a7b441cb1959cfc7093b7f"},
		{"empty", "", "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"},
		{"long", long, "4411c3918a30bae8a8c4cf48e4e1e6d75a1fe754"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			expect := HashSet{intoto.AlgorithmGitBlob: tc.expect}

			path := filepath.Join(t.TempDir(), "data")
			require.NoError(t, os.WriteFile(path, []byte(tc.data), 0o600))
			file, err := os.Open(path) //nolint:gosec // A file the test wrote
			require.NoError(t, err)
			defer file.Close() //nolint:errcheck

			// The first three state their size and are hashed as they are
			// read. The last one does not: it is kept until it ends.
			for name, reader := range map[string]io.Reader{
				"strings-reader": strings.NewReader(tc.data),
				"bytes-reader":   bytes.NewReader([]byte(tc.data)),
				"file":           file,
				"stream":         io.MultiReader(strings.NewReader(tc.data)),
			} {
				set, err := New().hashReader(reader, gitBlobOpt)
				require.NoError(t, err, name)
				require.Equal(t, expect, *set, name)
			}
		})
	}

	t.Run("with-other-algorithms", func(t *testing.T) {
		t.Parallel()
		set, err := New().hashReader(strings.NewReader("abc"), WithAlgorithms([]intoto.HashAlgorithm{
			intoto.AlgorithmSHA1, intoto.AlgorithmGitBlob,
		}))
		require.NoError(t, err)
		require.Equal(t, HashSet{
			intoto.AlgorithmSHA1:    "a9993e364706816aba3e25717850c26c9cd0d89d",
			intoto.AlgorithmGitBlob: "f2ba8f84ab5c1bce84a7b441cb1959cfc7093b7f",
		}, *set)
	})

	t.Run("partly-read-file", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(t.TempDir(), "data")
		require.NoError(t, os.WriteFile(path, []byte("skipabc"), 0o600))
		file, err := os.Open(path) //nolint:gosec // A file the test wrote
		require.NoError(t, err)
		defer file.Close() //nolint:errcheck
		_, err = file.Seek(4, io.SeekStart)
		require.NoError(t, err)

		set, err := New().hashReader(file, gitBlobOpt)
		require.NoError(t, err)
		require.Equal(t, HashSet{intoto.AlgorithmGitBlob: "f2ba8f84ab5c1bce84a7b441cb1959cfc7093b7f"}, *set)
	})

	t.Run("sha256-object-format", func(t *testing.T) {
		t.Parallel()
		for name, reader := range map[string]io.Reader{
			"sized":   strings.NewReader("abc"),
			"unsized": io.MultiReader(strings.NewReader("abc")),
		} {
			set, err := New().hashReader(reader, gitBlobOpt, WithGitSHA256(true))
			require.NoError(t, err, name)
			require.Equal(t, HashSet{intoto.AlgorithmGitBlob: "c1cf6e465077930e88dc5136641d402f72a229ddd996f627d60e9639eaba35a6"}, *set, name)
		}
	})

	t.Run("hash-is-reusable", func(t *testing.T) {
		t.Parallel()
		for name, h := range map[string]interface {
			io.Writer
			Sum([]byte) []byte
			Reset()
		}{
			"sized": newSizedGitBlob(gitObjectHash(false), 3), "unsized": newGitBlob(),
		} {
			for range 2 {
				_, err := h.Write([]byte("abc"))
				require.NoError(t, err)
				require.Equal(t, "f2ba8f84ab5c1bce84a7b441cb1959cfc7093b7f", hex.EncodeToString(h.Sum(nil)), name)
				h.Reset()
			}
		}
	})
}

// TestAlgorithmsNotOfStreams checks that the algorithms of the in-toto
// catalog that are not computed from the bytes of a file are refused. A
// value computed for them would be something else under their name.
func TestAlgorithmsNotOfStreams(t *testing.T) {
	t.Parallel()
	for _, algo := range []intoto.HashAlgorithm{
		intoto.AlgorithmGitCommit, intoto.AlgorithmGitTag,
		intoto.AlgorithmGitTree, intoto.AlgorithmDirHash,
	} {
		t.Run(string(algo), func(t *testing.T) {
			t.Parallel()
			_, err := New().hashReader(
				strings.NewReader("abc"), WithAlgorithms([]intoto.HashAlgorithm{algo}),
			)
			require.Error(t, err)

			// Set straight in the options, without the check of the option
			// function.
			h := New()
			h.Options.Algorithms = []intoto.HashAlgorithm{algo}
			_, err = h.HashReaders([]io.Reader{strings.NewReader("abc")})
			require.Error(t, err)
		})
	}
}
