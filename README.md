# github.com/carabiner-dev/hasher

A simple go module to hash data focused on simplicity, performance and
ease of use.

## Install the Module

To install in your project simply use `go get`:

```
go get github.com/carabiner-dev/hasher
```

## Examples

The hasher object can hash lists of `io.Reader` or a list of file paths:

```golang
package main

import (
    "github.com/carabiner-dev/hasher"
    intoto "github.com/in-toto/attestation/go/v1"
)

// Simple program to compute checksums of files
func main() {
    h := hasher.New()

    // Configure the algorithms hasher will use (optional):
    h.Options.Algorithms = []intoto.HashAlgorithm{
		intoto.AlgorithmSHA256, intoto.AlgorithmSHA512,
	}

    // Configure how many files to hash at once:
    h.Options.MaxParallel = 2

    // Run the hasher:
    hashes, err := h.HashFiles([]string{
        "hello.txt", "README.md",
    })
    if err != nil {
        os.Exit(1)
    }

    // Print the results:
    for path, hs := range hashes {
        fmt.Println(path + ":")
        for algo, value := range hs {
            fmt.Printf("  %s:%s\n", algo, value)
        }
    }
}
```

The resulting types can be natively converted to in-toto Resource
Descriptors to easily use them when building attestations:

```golang
  // Hash a bunch of files:
  hashes, err := h.HashFiles([]string{"hello.txt", "README.md",})

  // Convert to a slice of intoto.ResourceDescriptor:
  descriptors = hashes.ToResourceDescriptors()
```

## Implementation

The hasher implementation runs the hashing processes in parallel. While
the sums for each algorithm are computed serially, hasher handles four
input streams at the same time by default. Set `MaxParallel` in the options
to change it.

The supported hashes are those of the
[hashing algorithms recognized in the in-toto project](https://github.com/in-toto/attestation/blob/main/go/v1/resource_descriptor.go)
that are computed from a stream of bytes: the MD5, SHA-1, SHA-2 and SHA-3
families and `gitBlob`, the name git gives to a blob with the data. The
`gitCommit`, `gitTag`, `gitTree` and `dirHash` algorithms of the catalog are
not computed from the bytes of a file and asking for them is an error.

`gitBlob` is computed with SHA-1, as most repositories name their objects.
Set `GitSHA256` in the options to get the name of the blob in the sha256
object format.

## Checking hashes

`CheckReader` hashes a stream in the algorithms of a set of expected hashes
and compares them:

```golang
  err := h.CheckReader(f, &hasher.HashSet{
      intoto.AlgorithmSHA256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
  })

  var mismatch *hasher.MismatchError
  if errors.As(err, &mismatch) {
      // The data has other hashes: mismatch.Algorithms names which,
      // mismatch.Expected and mismatch.Computed have the values.
  }
```

It returns nil when every hash matches. Any error other than a
`MismatchError` means the data could not be checked. `VerifyReader` does the
same check and returns a bool.

Files are opened as their turn to be hashed comes, so hashing a list of
paths never holds more files open than streams are handled at a time.

## License

This module is open source, licensed under the Apache 2.0 license
