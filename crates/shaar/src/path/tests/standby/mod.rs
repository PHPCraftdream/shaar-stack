// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
//! The standby owner against scripted native and fallback dialers under paused time:
//! every dial and loss happens at a known millisecond, so each contract has exact offsets.

mod expedite;
mod fakes;
mod maintenance;
mod on_demand;
mod primary;
mod retained;
