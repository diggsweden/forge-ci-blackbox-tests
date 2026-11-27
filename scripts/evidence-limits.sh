#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government
# SPDX-License-Identifier: CC0-1.0
# Shared byte budgets for compatibility evidence capture, bounding and sealing.
# Sourced by the workflow and evidence scripts; these are their shared constants.
# shellcheck disable=SC2034

readonly evidence_manifest_limit_bytes=$((2 << 20))
readonly evidence_events_limit_bytes=$((10 << 20))
readonly evidence_artifact_limit_bytes=$((15 << 20))
readonly evidence_image_limit_bytes=$((128 << 10))
readonly evidence_metadata_limit_bytes=$((64 << 10))
# Reserve space for evidence-status.txt, omission records and SHA256SUMS.
readonly evidence_seal_reserve_bytes=$((128 << 10))
