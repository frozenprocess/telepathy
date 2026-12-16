// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 The Telepathy Authors
//
// This file is part of Telepathy.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package e2e

import "embed"

// Cases embeds the e2e testdata corpus (per-case directories containing
// meta.yaml, topology.yaml, policy.yaml, and assertions.yaml) so downstream
// consumers can load the verified Kubernetes/Calico policy patterns without
// enabling the e2e build tag.
//
//go:embed testdata
var Cases embed.FS
