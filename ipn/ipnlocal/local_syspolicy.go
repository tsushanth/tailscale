// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Package ipnlocal is the heart of the Tailscale node agent that controls
// all the other misc pieces of the Tailscale node.

//go:build !windows

package ipnlocal

import (
	"errors"

	"tailscale.com/util/syspolicy/source"
)

func newUserPolicyStore(uid string) (source.Store, error) {
	return nil, errors.New("per-user policy stores are not supported on this platform")
}
