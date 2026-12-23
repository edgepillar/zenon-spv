// SPDX-License-Identifier: MIT

package main

import (
	"flag"
	"strconv"

	"github.com/edgepillar/zenon-spv/internal/verify"
)

// knownProducerFlags are the options of the commands that check blocks or describe the
// settings for it.
type knownProducerFlags struct {
	flags   *flag.FlagSet
	path    *string
	minimum *decimal
}

// decimal is a flag value. flag.Int would read 010 as 8.
type decimal int

func (d *decimal) String() string { return strconv.Itoa(int(*d)) }

func (d *decimal) Set(raw string) error {
	n, err := strconv.Atoi(raw)
	if err == nil {
		*d = decimal(n)
	}
	return err
}

func registerKnownProducers(fs *flag.FlagSet) knownProducerFlags {
	minimum := decimal(verify.DefaultMinKnownProducers)
	fs.Var(&minimum, "min-known-producers", "different known producers that must support the momentum of a block (with --known-producers only)")
	return knownProducerFlags{
		flags:   fs,
		path:    fs.String("known-producers", "", "producer schedule file with producers that are known to be real; a block is then accepted only in a momentum that enough of them support (proof and inspection commands only)"),
		minimum: &minimum,
	}
}

func (k knownProducerFlags) selected() bool {
	selected := false
	k.flags.Visit(func(f *flag.Flag) {
		selected = selected || f.Name == "known-producers" || f.Name == "min-known-producers"
	})
	return selected
}

// incomplete is true for an empty path, a number without a list, and a number below 1.
// None of them may turn the check off silently.
func (k knownProducerFlags) incomplete() bool {
	return k.selected() && (*k.path == "" || *k.minimum < 1)
}

// load reads the list and checks that it works with the anchor and the policy.
func (k knownProducerFlags) load(anchor verify.GenesisTrustRoot, policy verify.Policy) (verify.KnownProducerOptions, error) {
	if *k.path == "" {
		return verify.KnownProducerOptions{}, nil
	}
	schedule, err := verify.LoadProducerSchedule(*k.path)
	if err != nil {
		return verify.KnownProducerOptions{}, err
	}
	options := verify.KnownProducerOptions{Known: verify.KnownProducersIn(schedule), Minimum: int(*k.minimum)}
	return options, options.ValidateFor(anchor, policy)
}
