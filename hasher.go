// SPDX-FileCopyrightText: Copyright 2025 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package hasher

import (
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"reflect"
	"slices"
	"sync"

	intoto "github.com/in-toto/attestation/go/v1"
	"github.com/nozzle/throttler"
)

// ErrNilReader is returned when asked to hash a reader that is nil.
var ErrNilReader = errors.New("unable to hash: reader is nil")

// isNilReader reports if a reader is nil or holds a nil pointer. Reading
// from either panics, and hashing runs in goroutines of the hasher where
// the caller cannot recover it.
func isNilReader(r io.Reader) bool {
	if r == nil {
		return true
	}
	v := reflect.ValueOf(r)
	return v.Kind() == reflect.Pointer && v.IsNil()
}

// New returns a new Hasher configured with the default options
func New() *Hasher {
	opts := defaultOptions
	// The list of algorithms is copied, a hasher that changes its own
	// would otherwise change the defaults of every other.
	opts.Algorithms = slices.Clone(defaultOptions.Algorithms)
	return &Hasher{
		Options: opts,
	}
}

// NewHashSet returns a new hashset from any map of string-like things
func NewHashSet[K ~string, T ~string](data map[K]T) *HashSet {
	ret := HashSet{}
	for algo, val := range data {
		ret[intoto.HashAlgorithm(algo)] = string(val)
	}
	return &ret
}

// Hasher is an object that has methods to hash data.
type Hasher struct {
	Options Options
}

type (
	// HashSet captures a set of hashes of the same artifact.
	HashSet map[intoto.HashAlgorithm]string

	// FileHashSet captures a set of hashes of the same artifact
	// indexed by its path.
	FileHashSet map[string]HashSet

	// HashSetList is an array of HashSets.
	HashSetList []HashSet
)

// HashFiles gets a list of paths and returns the hashes of the files indexed
// by path. A path repeated in the list is hashed each time it appears and
// included once in the result.
//
// Each file is opened when its turn to be hashed comes and closed when it is
// done, so no more than Options.MaxParallel files are open at a time.
func (h *Hasher) HashFiles(paths []string) (*FileHashSet, error) {
	hashes, err := h.hashEach(len(paths), func(i int) (io.Reader, func(), error) {
		f, err := os.Open(paths[i])
		if err != nil {
			return nil, nil, fmt.Errorf("opening file: %w", err)
		}
		return f, func() { f.Close() }, nil //nolint:errcheck,gosec // Opened for reading
	})
	if err != nil {
		return nil, fmt.Errorf("hashing files: %w", err)
	}

	// Assemble the results
	ret := FileHashSet{}
	for i, path := range paths {
		ret[path] = (*hashes)[i]
	}

	return &ret, nil
}

// HashReaders hashes the data of a list of readers and returns their hashes
// in the same order. Up to Options.MaxParallel readers are read at a time.
func (h *Hasher) HashReaders(readers []io.Reader) (*HashSetList, error) {
	return h.hashEach(len(readers), func(i int) (io.Reader, func(), error) {
		return readers[i], func() {}, nil
	})
}

// hashEach hashes n streams of data, Options.MaxParallel of them at a time,
// and returns their hashes in order. The open function is called to get
// stream i when its turn comes and returns it with a function to release it
// once it has been read.
func (h *Hasher) hashEach(n int, open func(i int) (io.Reader, func(), error)) (*HashSetList, error) {
	ret := make(HashSetList, n)
	errs := []error{}

	// An unset or invalid number of workers gets the default.
	workers := h.Options.MaxParallel
	if workers < 1 {
		workers = defaultOptions.MaxParallel
	}

	var (
		retMu sync.Mutex
		errMu sync.Mutex
	)
	t := throttler.New(workers, n)
	for i := range n {
		go func() {
			var err error
			defer func() { t.Done(err) }()

			hashes, err := func() (*HashSet, error) {
				r, done, err := open(i)
				if err != nil {
					return nil, err
				}
				defer done()
				return h.hashReader(r)
			}()
			if err != nil {
				errMu.Lock()
				errs = append(errs, err)
				errMu.Unlock()
				return
			}
			retMu.Lock()
			ret[i] = *hashes
			retMu.Unlock()
		}()
		t.Throttle()
	}

	if err := errors.Join(errs...); err != nil {
		return nil, err
	}

	return &ret, nil
}

// hashReader hashes the data stream read from r into the configured
// algorithms. While IO writing is paralelized, the hash computation is
// done serially as threads are controlled in the calling functions.
func (h *Hasher) hashReader(r io.Reader, fn ...OptFn) (*HashSet, error) {
	if isNilReader(r) {
		return nil, ErrNilReader
	}
	opts := h.Options
	for _, f := range fn {
		if err := f(&opts); err != nil {
			return nil, err
		}
	}
	if len(opts.Algorithms) == 0 {
		return nil, fmt.Errorf("no algorithms configured in hasher")
	}
	ret := HashSet{}
	var mutex sync.Mutex
	writers := []io.Writer{}
	blobSize := int64(-1)

	for _, algo := range opts.Algorithms {
		cryptoHasher := HasherFactory.GetHasher(algo)
		if cryptoHasher == nil {
			return nil, fmt.Errorf("no hasher found for %q", algo)
		}

		// A git blob is named after its size and its data. Knowing the
		// size beforehand lets the data be hashed without keeping it.
		if algo == intoto.AlgorithmGitBlob {
			newHash := gitObjectHash(opts.GitSHA256)
			cryptoHasher = newUnsizedGitBlob(newHash)
			if size, ok := readerSize(r); ok {
				cryptoHasher = newSizedGitBlob(newHash, size)
				blobSize = size
			}
		}

		writers = append(writers, cryptoHasher)
	}

	mw := io.MultiWriter(writers...)
	read, err := io.Copy(mw, r)
	if err != nil {
		return nil, fmt.Errorf("copying io stream to crypto hasher: %w", err)
	}
	if blobSize >= 0 && read != blobSize {
		return nil, fmt.Errorf(
			"computing %s: read %d bytes of data that was %d bytes long when it was opened",
			intoto.AlgorithmGitBlob, read, blobSize,
		)
	}

	for i, w := range writers {
		mutex.Lock()
		hshr, ok := w.(hash.Hash)
		if !ok {
			return nil, fmt.Errorf("invalid hasher")
		}
		ret[opts.Algorithms[i]] = fmt.Sprintf("%x", hshr.Sum(nil))
		mutex.Unlock()
	}

	return &ret, nil
}
