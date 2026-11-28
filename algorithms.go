// SPDX-FileCopyrightText: Copyright 2025 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package hasher

import (
	"crypto"
	"crypto/md5"  //nolint:gosec // Required to support md5
	"crypto/sha1" //nolint:gosec // Required to support sha1
	"crypto/sha256"
	"hash"

	intoto "github.com/in-toto/attestation/go/v1"
	"golang.org/x/crypto/sha3"
)

// HasherFactoryMap is a map that can create hash.Hash objects for
// all the recognized algorithm types.
type HasherFactoryMap map[intoto.HashAlgorithm]func() hash.Hash

func (hf *HasherFactoryMap) GetHasher(algo intoto.HashAlgorithm) hash.Hash {
	if _, ok := (*hf)[algo]; ok {
		return (*hf)[algo]()
	}
	return nil
}

// HasherFactory is a preconfigured hasher map with the algorithms of the
// in-toto catalog that are computed from a stream of bytes.
//
// The rest of the catalog is left out, as the bytes of a file are not what
// they are computed from: gitCommit, gitTag and gitTree name git objects
// built from other objects and dirHash is computed over a directory.
var HasherFactory = HasherFactoryMap{
	intoto.AlgorithmMD5:        md5.New,
	intoto.AlgorithmSHA1:       sha1.New,
	intoto.AlgorithmSHA224:     crypto.SHA224.New,
	intoto.AlgorithmSHA512_224: crypto.SHA512_224.New,
	intoto.AlgorithmSHA256:     sha256.New,
	intoto.AlgorithmSHA512_256: crypto.SHA512_256.New,
	intoto.AlgorithmSHA384:     crypto.SHA384.New,
	intoto.AlgorithmSHA512:     crypto.SHA512.New,
	intoto.AlgorithmSHA3_224:   crypto.SHA3_224.New,
	intoto.AlgorithmSHA3_256:   crypto.SHA3_256.New,
	intoto.AlgorithmSHA3_384:   sha3.New384,
	intoto.AlgorithmSHA3_512:   sha3.New512,
	intoto.AlgorithmGitBlob:    newGitBlob,
}
