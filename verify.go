// SPDX-FileCopyrightText: Copyright 2025 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package hasher

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	intoto "github.com/in-toto/attestation/go/v1"
)

// MismatchError is returned by CheckReader when the data does not have one
// or more of the expected hashes.
type MismatchError struct {
	// Algorithms lists the algorithms whose hash did not match, sorted.
	Algorithms []intoto.HashAlgorithm

	// Expected and Computed hold, for each of those algorithms, the hash
	// that was expected and the one the data has.
	Expected HashSet
	Computed HashSet
}

func (e *MismatchError) Error() string {
	names := make([]string, len(e.Algorithms))
	for i, algo := range e.Algorithms {
		names[i] = string(algo)
	}
	return fmt.Sprintf("hash does not match in %s", strings.Join(names, ", "))
}

// CheckReader hashes the data read from r in the algorithms of the set and
// compares the results with it. It returns nil when every hash matches and
// a *MismatchError naming the algorithms that do not when some differ.
//
// Any other error means the data could not be checked: the set is empty,
// it has an algorithm the hasher cannot compute or reading failed.
//
// Hashes are compared ignoring case. A gitBlob hash of the size of a
// SHA-256 is compared with the name of the blob in the sha256 object
// format of git.
func (h *Hasher) CheckReader(r io.Reader, set *HashSet) error {
	if set == nil || len(*set) == 0 {
		return errors.New("no hashes to check the data against")
	}

	algos := make([]intoto.HashAlgorithm, 0, len(*set))
	for a := range *set {
		algos = append(algos, a)
	}
	slices.Sort(algos)

	gitSHA256 := len((*set)[intoto.AlgorithmGitBlob]) == sha256.Size*2
	control, err := h.hashReader(r, WithAlgorithms(algos), WithGitSHA256(gitSHA256))
	if err != nil {
		return fmt.Errorf("hashing stream: %w", err)
	}

	mismatch := &MismatchError{Expected: HashSet{}, Computed: HashSet{}}
	for _, algo := range algos {
		if strings.EqualFold((*set)[algo], (*control)[algo]) {
			continue
		}
		mismatch.Algorithms = append(mismatch.Algorithms, algo)
		mismatch.Expected[algo] = (*set)[algo]
		mismatch.Computed[algo] = (*control)[algo]
	}
	if len(mismatch.Algorithms) > 0 {
		return mismatch
	}
	return nil
}

// VerifyReader compares a set of hashes against a reader data. If all
// match then it returns true. If a hash mismatches, it returns false.
// To learn which hashes did not match use CheckReader.
func (h *Hasher) VerifyReader(r io.Reader, set *HashSet) (bool, error) {
	err := h.CheckReader(r, set)
	var mismatch *MismatchError
	switch {
	case err == nil:
		return true, nil
	case errors.As(err, &mismatch):
		return false, nil
	default:
		return false, err
	}
}
