// SPDX-FileCopyrightText: Copyright 2025 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package hasher

import (
	"path/filepath"
	"slices"

	intoto "github.com/in-toto/attestation/go/v1"
)

// ToResourceDescriptors returns a resource descriptor for each file of the
// set, with its hashes, its path as the URI and its base name as the name.
// The descriptors are sorted by path, so the same set always gives the same
// list.
func (fhs *FileHashSet) ToResourceDescriptors() []*intoto.ResourceDescriptor {
	paths := make([]string, 0, len(*fhs))
	for path := range *fhs {
		paths = append(paths, path)
	}
	slices.Sort(paths)

	ret := make([]*intoto.ResourceDescriptor, len(paths))
	for i, path := range paths {
		hs := (*fhs)[path]
		ret[i] = hs.ToResourceDescriptor()
		ret[i].Uri = path
		ret[i].Name = filepath.Base(path)
	}

	return ret
}

// ToResourceDescriptors returns a resource descriptor with the hashes of each
// set of the list, in the same order.
func (hsl *HashSetList) ToResourceDescriptors() []*intoto.ResourceDescriptor {
	ret := make([]*intoto.ResourceDescriptor, len(*hsl))
	for i, hs := range *hsl {
		ret[i] = hs.ToResourceDescriptor()
	}

	return ret
}

// ToResourceDescriptor returns a resource descriptor with the hashes of the
// set as its digest.
func (hs *HashSet) ToResourceDescriptor() *intoto.ResourceDescriptor {
	resdes := &intoto.ResourceDescriptor{
		Digest: map[string]string{},
	}

	for algo, val := range *hs {
		resdes.Digest[string(algo)] = val
	}

	return resdes
}
