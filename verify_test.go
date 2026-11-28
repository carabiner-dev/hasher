// SPDX-FileCopyrightText: Copyright 2025 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package hasher

import (
	"io"
	"strings"
	"testing"
	"testing/iotest"

	intoto "github.com/in-toto/attestation/go/v1"
	"github.com/stretchr/testify/require"
)

func TestVerifyReader(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		data    string
		hashes  HashSet
		expect  bool
		mustErr bool
	}{
		{
			"match", "Hello, and goodbye", HashSet{
				"sha1": "5ec989318dc1c90e77d30e7370316c0af35a288f",
			}, true, false,
		},
		{
			"match-multi-algos", "Hello, and goodbye", HashSet{
				"sha1":   "5ec989318dc1c90e77d30e7370316c0af35a288f",
				"sha256": "79a6961096e3c039279a85201ff9e16bc6d18791d8775e53fea6a317e91b0366",
				"sha512": "420b4956644a0612ca4e929ae00361182cdfdede59276702ab8de41cf705c9281592a8d903e81ea5a9884e40e118aa341ed5f6916ddb2b877fa9a5ab50437779",
			}, true, false,
		},
		{
			"no-match", "Hello, and goodbye but more!", HashSet{
				"sha1": "5ec989318dc1c90e77d30e7370316c0af35a288f",
			}, false, false,
		},
		{
			"no-match-multi-algos", "Hello, and goodbye but more!", HashSet{
				"sha1":   "5ec989318dc1c90e77d30e7370316c0af35a288f",
				"sha256": "79a6961096e3c039279a85201ff9e16bc6d18791d8775e53fea6a317e91b0366",
				"sha512": "420b4956644a0612ca4e929ae00361182cdfdede59276702ab8de41cf705c9281592a8d903e81ea5a9884e40e118aa341ed5f6916ddb2b877fa9a5ab50437779",
			}, false, false,
		},
		{
			"unknown-algo", "Hello, and goodbye but more!", HashSet{
				"sha420": "79a6961096e3c039279a85201ff9e16bc6d18791d8775e53fea6a317e91b0366",
			}, false, true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res, err := New().VerifyReader(strings.NewReader(tc.data), &tc.hashes)
			if tc.mustErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.expect, res)
		})
	}
}

func TestCheckReader(t *testing.T) {
	t.Parallel()
	const (
		data      = "abc"
		sha256sum = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
		sha1sum   = "a9993e364706816aba3e25717850c26c9cd0d89d"
		blobSHA1  = "f2ba8f84ab5c1bce84a7b441cb1959cfc7093b7f"
		blobSHA2  = "c1cf6e465077930e88dc5136641d402f72a229ddd996f627d60e9639eaba35a6"
		wrong     = "0000000000000000000000000000000000000000"
	)

	for _, tc := range []struct {
		name     string
		hashes   HashSet
		mismatch []intoto.HashAlgorithm
		mustErr  bool
	}{
		{"match", HashSet{"sha256": sha256sum, "sha1": sha1sum}, nil, false},
		{"match-uppercase", HashSet{"sha256": strings.ToUpper(sha256sum)}, nil, false},
		{"one-of-two-differs", HashSet{"sha256": sha256sum, "sha1": wrong}, []intoto.HashAlgorithm{"sha1"}, false},
		{"all-differ-sorted", HashSet{"sha256": wrong, "sha1": wrong, "md5": wrong}, []intoto.HashAlgorithm{"md5", "sha1", "sha256"}, false},
		{"git-blob-sha1", HashSet{"gitBlob": blobSHA1}, nil, false},
		{"git-blob-sha256", HashSet{"gitBlob": blobSHA2}, nil, false},
		{"git-blob-differs", HashSet{"gitBlob": wrong}, []intoto.HashAlgorithm{"gitBlob"}, false},
		// A plain SHA-1 or SHA-256 of the data is not the name of its blob.
		{"git-blob-is-not-sha1", HashSet{"gitBlob": sha1sum}, []intoto.HashAlgorithm{"gitBlob"}, false},
		{"git-blob-is-not-sha256", HashSet{"gitBlob": sha256sum}, []intoto.HashAlgorithm{"gitBlob"}, false},
		{"empty-set", HashSet{}, nil, true},
		{"unknown-algo", HashSet{"sha420": sha256sum}, nil, true},
		{"not-of-streams", HashSet{"sha256": sha256sum, "gitCommit": sha1sum}, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := New().CheckReader(strings.NewReader(data), &tc.hashes)

			var mismatch *MismatchError
			switch {
			case tc.mustErr:
				require.Error(t, err)
				require.NotErrorAs(t, err, &mismatch, "the data was not checked, it is not a mismatch")
			case tc.mismatch == nil:
				require.NoError(t, err)
			default:
				require.ErrorAs(t, err, &mismatch)
				require.Equal(t, tc.mismatch, mismatch.Algorithms)
				for _, algo := range tc.mismatch {
					require.Equal(t, tc.hashes[algo], mismatch.Expected[algo])
					require.NotEmpty(t, mismatch.Computed[algo])
				}
				require.Len(t, mismatch.Expected, len(tc.mismatch))
			}

			// VerifyReader tells the same without the details.
			ok, verr := New().VerifyReader(strings.NewReader(data), &tc.hashes)
			require.Equal(t, tc.mustErr, verr != nil)
			require.Equal(t, err == nil, ok)
		})
	}

	t.Run("nil-set", func(t *testing.T) {
		t.Parallel()
		require.Error(t, New().CheckReader(strings.NewReader(data), nil))
	})

	t.Run("read-error-is-kept", func(t *testing.T) {
		t.Parallel()
		err := New().CheckReader(iotest.ErrReader(io.ErrUnexpectedEOF), &HashSet{"sha256": sha256sum})
		require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	})
}
