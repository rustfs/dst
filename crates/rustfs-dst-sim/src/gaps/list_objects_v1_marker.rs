// Copyright 2026 RustFS Team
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

//! Gap scenario for `rustfs/rustfs#10053` and `rustfs/rustfs#10256`:
//! ListObjects V1 delimiter pagination over common prefixes containing thousands
//! of delete markers, exact `<fallback>[rustfs_cache:v2,scan:1,payload:...]`
//! URL-safe unpadded base64 cursor resumption, `pending_prefix` directory-entry
//! boundary preservation, literal cache/scan-shaped key round-tripping,
//! `(bucket, prefix, delimiter)` scope validation, and live `SimCluster`
//! degraded-quorum listing verification across topologies.

use crate::ecstore::{PutConditions, SimCluster, StoreError};
use crate::oracle::ConsistencyOracle;
use crate::topology::TopologySpec;
use rustfs_dst_faults::probe::{AssertionKind, ProbeRegistry};
use rustfs_dst_runtime::rng::{RngSource, SimRng};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;

const LIST_CACHE_MARKER_PREFIX: &str = "[rustfs_cache:";
const LIST_SCAN_MARKER_TAG_PREFIX: &str = "rustfs_cache:v2,scan:1,payload:";
const SCAN_MARKER_PREFIX: &str = "[rustfs_cache:v2,scan:1,payload:";
const LIST_RETURN_ESCAPE_SUFFIX: &str = "[rustfs_cache:v2,return:]";
const MAX_SCAN_MARKER_BYTES: usize = 16 * 1024;
const MAX_SCAN_KEY_FIELD_BYTES: usize = 1024;
const MAX_FIXED_PAGES: usize = 128;
const MAX_FIXED_MARKER_BYTES: usize = 512;

const B64_URL_SAFE_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn b64_url_safe_no_pad_encode(input: &[u8]) -> String {
    if input.is_empty() {
        return String::new();
    }
    let out_len = (input.len() * 4).div_ceil(3);
    let mut out = String::with_capacity(out_len);
    let mut idx = 0usize;
    while idx + 3 <= input.len() {
        let triple = (u32::from(input[idx]) << 16)
            | (u32::from(input[idx + 1]) << 8)
            | u32::from(input[idx + 2]);
        out.push(B64_URL_SAFE_ALPHABET[((triple >> 18) & 0x3f) as usize] as char);
        out.push(B64_URL_SAFE_ALPHABET[((triple >> 12) & 0x3f) as usize] as char);
        out.push(B64_URL_SAFE_ALPHABET[((triple >> 6) & 0x3f) as usize] as char);
        out.push(B64_URL_SAFE_ALPHABET[(triple & 0x3f) as usize] as char);
        idx += 3;
    }
    match input.len() - idx {
        0 => {}
        1 => {
            let b0 = u32::from(input[idx]);
            out.push(B64_URL_SAFE_ALPHABET[((b0 >> 2) & 0x3f) as usize] as char);
            out.push(B64_URL_SAFE_ALPHABET[((b0 << 4) & 0x3f) as usize] as char);
        }
        2 => {
            let pair = (u32::from(input[idx]) << 8) | u32::from(input[idx + 1]);
            out.push(B64_URL_SAFE_ALPHABET[((pair >> 10) & 0x3f) as usize] as char);
            out.push(B64_URL_SAFE_ALPHABET[((pair >> 4) & 0x3f) as usize] as char);
            out.push(B64_URL_SAFE_ALPHABET[((pair << 2) & 0x3f) as usize] as char);
        }
        _ => unreachable!(),
    }
    out
}

fn b64_url_safe_val(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

fn b64_url_safe_no_pad_decode(input: &str) -> Result<Vec<u8>, String> {
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if bytes.len() % 4 == 1 {
        return Err("invalid base64url length".to_string());
    }
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    let mut idx = 0usize;
    while idx + 4 <= bytes.len() {
        let v0 =
            b64_url_safe_val(bytes[idx]).ok_or_else(|| "invalid base64url byte 0".to_string())?;
        let v1 = b64_url_safe_val(bytes[idx + 1])
            .ok_or_else(|| "invalid base64url byte 1".to_string())?;
        let v2 = b64_url_safe_val(bytes[idx + 2])
            .ok_or_else(|| "invalid base64url byte 2".to_string())?;
        let v3 = b64_url_safe_val(bytes[idx + 3])
            .ok_or_else(|| "invalid base64url byte 3".to_string())?;
        let triple =
            (u32::from(v0) << 18) | (u32::from(v1) << 12) | (u32::from(v2) << 6) | u32::from(v3);
        out.push(((triple >> 16) & 0xff) as u8);
        out.push(((triple >> 8) & 0xff) as u8);
        out.push((triple & 0xff) as u8);
        idx += 4;
    }
    match bytes.len() - idx {
        0 => {}
        2 => {
            let v0 = b64_url_safe_val(bytes[idx])
                .ok_or_else(|| "invalid base64url tail 0".to_string())?;
            let v1 = b64_url_safe_val(bytes[idx + 1])
                .ok_or_else(|| "invalid base64url tail 1".to_string())?;
            if (v1 & 0x0f) != 0 {
                return Err("non-zero trailing bits in 2-char base64url tail".to_string());
            }
            out.push((v0 << 2) | (v1 >> 4));
        }
        3 => {
            let v0 = b64_url_safe_val(bytes[idx])
                .ok_or_else(|| "invalid base64url tail 0".to_string())?;
            let v1 = b64_url_safe_val(bytes[idx + 1])
                .ok_or_else(|| "invalid base64url tail 1".to_string())?;
            let v2 = b64_url_safe_val(bytes[idx + 2])
                .ok_or_else(|| "invalid base64url tail 2".to_string())?;
            if (v2 & 0x03) != 0 {
                return Err("non-zero trailing bits in 3-char base64url tail".to_string());
            }
            let pair = (u32::from(v0) << 10) | (u32::from(v1) << 4) | u32::from(v2 >> 2);
            out.push(((pair >> 8) & 0xff) as u8);
            out.push((pair & 0xff) as u8);
        }
        _ => unreachable!(),
    }
    Ok(out)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScanCursorPayload {
    version: u8,
    bucket: String,
    prefix: String,
    delimiter: String,
    after: String,
    pending_prefix: Option<String>,
    fallback: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ListingEngineConfig {
    /// PR #10094 (`#10053`): pass validated V1 scan cursors to `continuation_token`
    /// instead of V2 `start_after` (`escape_list_marker`). Setting `false` on the
    /// exact same state machine reproduces the production `#10053` re-wrap bug.
    v1_passthrough_enabled: bool,
    /// PR #10256: require `marker_resumes_scan(bucket, prefix, delimiter, marker)`
    /// before routing scan-shaped V1 markers to `continuation_token`, so forged,
    /// tampered, or cross-scope scan-shaped markers resume as literal S3 keys.
    v1_scope_check_enabled: bool,
    /// Preserve `DirEntry(cp)` across `forward_past` when `cp <= after` and
    /// `pending_prefix.as_deref() == Some(cp)`. Setting `false` proves ignoring
    /// `pending_prefix` prunes `DirEntry("p/C/")` and drops `"p/C/"`.
    preserve_pending_prefix: bool,
}

impl Default for ListingEngineConfig {
    fn default() -> Self {
        Self {
            v1_passthrough_enabled: true,
            v1_scope_check_enabled: true,
            preserve_pending_prefix: true,
        }
    }
}

fn folded_listing_prefix<'a>(key: &'a str, prefix: &str, delimiter: &str) -> Option<&'a str> {
    if delimiter.is_empty() {
        return None;
    }
    let suffix = key.strip_prefix(prefix)?;
    let end = prefix.len() + suffix.find(delimiter)? + delimiter.len();
    key.get(..end)
}

fn scan_cursor_error() -> String {
    "invalid listing scan continuation".to_string()
}

fn encode_scan_cursor(payload: &ScanCursorPayload) -> String {
    let raw = serde_json::to_vec(payload).expect("serialize scan cursor payload");
    let encoded = b64_url_safe_no_pad_encode(&raw);
    format!(
        "{}[rustfs_cache:v2,scan:1,payload:{encoded}]",
        payload.fallback.as_deref().unwrap_or_default()
    )
}

fn decode_scan_cursor_wire(marker: &str) -> Result<(usize, ScanCursorPayload), String> {
    if marker.len() > MAX_SCAN_MARKER_BYTES {
        return Err(scan_cursor_error());
    }
    let (start, tag) = marker
        .rfind(LIST_CACHE_MARKER_PREFIX)
        .and_then(|start| {
            marker[start..]
                .strip_suffix(']')
                .map(|tag| (start, &tag[1..]))
        })
        .filter(|(_, tag)| tag.starts_with(LIST_SCAN_MARKER_TAG_PREFIX))
        .ok_or_else(scan_cursor_error)?;
    let encoded = tag
        .strip_prefix(LIST_SCAN_MARKER_TAG_PREFIX)
        .ok_or_else(scan_cursor_error)?;
    let bytes = b64_url_safe_no_pad_decode(encoded).map_err(|_| scan_cursor_error())?;
    let payload: ScanCursorPayload =
        serde_json::from_slice(&bytes).map_err(|_| scan_cursor_error())?;
    Ok((start, payload))
}

/// Exact mirror of `crates/ecstore/src/store/list_objects.rs::escape_list_marker`:
/// checks `marker.rfind("[rustfs_cache:").is_some_and(|s| marker[s..].contains(']'))`
/// and **appends** `[rustfs_cache:v2,return:]`.
fn escape_list_marker(marker: &str) -> String {
    if marker
        .rfind(LIST_CACHE_MARKER_PREFIX)
        .is_some_and(|start| marker[start..].contains(']'))
    {
        format!("{marker}{LIST_RETURN_ESCAPE_SUFFIX}")
    } else {
        marker.to_owned()
    }
}

fn has_trailing_listing_scan_tag(marker: &str) -> bool {
    marker
        .rfind(LIST_CACHE_MARKER_PREFIX)
        .and_then(|start| marker[start..].strip_suffix(']').map(|tag| &tag[1..]))
        .is_some_and(|tag| tag.starts_with(LIST_SCAN_MARKER_TAG_PREFIX))
}

/// Exact mirror of `rustfs/src/app/bucket_usecase/list_objects.rs::is_v1_passthrough_cursor`.
fn is_v1_passthrough_cursor(marker: &str) -> bool {
    let mut stem = marker;
    while let Some(stripped) = stem.strip_suffix(LIST_RETURN_ESCAPE_SUFFIX) {
        stem = stripped;
    }
    has_trailing_listing_scan_tag(stem)
}

fn is_legacy_continuation_tag(tag_body: &str) -> bool {
    let mut has_list_cache = false;
    for tag in tag_body.split(',') {
        let Some((key, value)) = tag.split_once(':') else {
            continue;
        };
        match key {
            "rustfs_cache" => match value {
                "v1" | "v2" => has_list_cache = true,
                _ => return false,
            },
            "src" if !matches!(value, "walker" | "metacache" | "cache") => return false,
            "gen" if value.is_empty() => return false,
            _ => {}
        }
    }
    has_list_cache
}

#[derive(Clone, Debug, Default)]
struct ListPathOptions {
    bucket: String,
    prefix: String,
    separator: Option<String>,
    marker: Option<String>,
    logical_marker: Option<String>,
    pending_prefix: Option<String>,
    scan_marker: bool,
}

impl ListPathOptions {
    /// Exact mirror of `ListPathOptions::parse_object_marker` (`list_objects.rs:1371-1417`).
    fn parse_object_marker(&mut self) -> Result<(), String> {
        let marker = self.marker.as_deref().unwrap_or_default().to_owned();
        let has_scan_suffix = marker
            .rfind(LIST_CACHE_MARKER_PREFIX)
            .and_then(|start| marker[start..].strip_suffix(']').map(|tag| &tag[1..]))
            .is_some_and(|tag| tag.starts_with(LIST_SCAN_MARKER_TAG_PREFIX));
        if has_scan_suffix {
            let (start, cursor) = decode_scan_cursor_wire(&marker)?;
            let delimiter = self.separator.as_deref().unwrap_or_default();
            let expected_pending = folded_listing_prefix(&cursor.after, &self.prefix, delimiter)
                .filter(|prefix| cursor.fallback.as_deref().is_none_or(|fb| *prefix > fb));
            if cursor.version != 1
                || cursor.bucket != self.bucket
                || cursor.prefix != self.prefix
                || delimiter.is_empty()
                || cursor.delimiter != delimiter
                || cursor.after.len() > MAX_SCAN_KEY_FIELD_BYTES
                || !cursor.after.starts_with(&self.prefix)
                || cursor.after.is_empty()
                || cursor.after.contains('\0')
                || cursor.fallback.as_deref().unwrap_or_default() != &marker[..start]
                || cursor.fallback.as_ref().is_some_and(|fallback| {
                    fallback.len() > MAX_SCAN_KEY_FIELD_BYTES
                        || !fallback.starts_with(&self.prefix)
                        || fallback > &cursor.after
                })
                || cursor.pending_prefix.as_deref() != expected_pending
            {
                return Err(scan_cursor_error());
            }
            self.marker = Some(cursor.after);
            self.logical_marker = cursor.fallback;
            self.pending_prefix = cursor.pending_prefix;
            self.scan_marker = true;
            return Ok(());
        }
        self.parse_marker();
        self.logical_marker = self.marker.clone();
        Ok(())
    }

    /// Exact mirror of `ListPathOptions::parse_marker` (`list_objects.rs:1419-1449`).
    fn parse_marker(&mut self) {
        let Some(marker) = self.marker.clone() else {
            return;
        };
        let Some(start_idx) = marker.rfind(LIST_CACHE_MARKER_PREFIX) else {
            return;
        };
        let Some(end_offset) = marker[start_idx..].rfind(']') else {
            return;
        };
        let end_idx = start_idx + end_offset;
        let tag_body = &marker[start_idx + 1..end_idx];
        if !is_legacy_continuation_tag(tag_body) {
            return;
        }
        self.marker = Some(marker[..start_idx].to_owned());
    }
}

fn encode_listing_scan_marker(
    opts: &ListPathOptions,
    after: &str,
    objects: &[String],
    prefixes: &[String],
) -> Result<String, String> {
    let delimiter = opts
        .separator
        .as_deref()
        .filter(|value| !value.is_empty())
        .ok_or_else(scan_cursor_error)?;
    let previous = (if opts.scan_marker {
        opts.logical_marker.as_deref()
    } else {
        opts.marker.as_deref()
    })
    .filter(|marker| marker.starts_with(&opts.prefix));
    let fallback = objects
        .iter()
        .map(String::as_str)
        .chain(prefixes.iter().map(String::as_str))
        .chain(previous)
        .max()
        .map(str::to_owned);
    let pending_prefix = folded_listing_prefix(after, &opts.prefix, delimiter)
        .filter(|prefix| fallback.as_deref().is_none_or(|marker| *prefix > marker))
        .map(str::to_owned);
    let payload = ScanCursorPayload {
        version: 1,
        bucket: opts.bucket.clone(),
        prefix: opts.prefix.clone(),
        delimiter: delimiter.to_owned(),
        after: after.to_owned(),
        pending_prefix,
        fallback,
    };
    Ok(encode_scan_cursor(&payload))
}

/// Exact mirror of `ECStore::marker_resumes_scan` (`list_objects.rs:1453-1462`, `#10256`).
fn marker_resumes_scan(bucket: &str, prefix: &str, delimiter: Option<&str>, marker: &str) -> bool {
    let mut opts = ListPathOptions {
        bucket: bucket.to_owned(),
        prefix: prefix.to_owned(),
        separator: delimiter
            .filter(|value| !value.is_empty())
            .map(str::to_owned),
        marker: Some(marker.to_owned()),
        ..Default::default()
    };
    opts.parse_object_marker().is_ok() && opts.scan_marker
}

#[derive(Clone, Debug)]
struct VersionEntry {
    is_delete_marker: bool,
}

#[derive(Clone, Debug, Default)]
struct KeyHistory {
    versions: Vec<VersionEntry>,
}

#[derive(Clone, Debug, Default)]
struct VersionedBucket {
    name: String,
    keys: BTreeMap<String, KeyHistory>,
}

impl VersionedBucket {
    fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            keys: BTreeMap::new(),
        }
    }

    fn put_object(&mut self, key: impl Into<String>) {
        self.keys
            .entry(key.into())
            .or_default()
            .versions
            .push(VersionEntry {
                is_delete_marker: false,
            });
    }

    fn delete_object(&mut self, key: impl Into<String>) {
        self.keys
            .entry(key.into())
            .or_default()
            .versions
            .push(VersionEntry {
                is_delete_marker: true,
            });
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RawChildEntry {
    key: String,
    is_delete_marker: bool,
}

/// Ordered namespace entries under `(prefix, delimiter)`, modeling explicit
/// directory entries (`DirEntry("p/C/")` sorted before `"p/C/@dm/00000"`) so
/// `forward_past` pruning exercises real directory-boundary preservation.
#[derive(Clone, Debug, PartialEq, Eq)]
enum NamespaceEntry {
    DirectObject {
        key: String,
        is_delete_marker: bool,
    },
    DirEntry {
        prefix: String,
        children: Vec<RawChildEntry>,
    },
}

impl NamespaceEntry {
    fn sort_key(&self) -> &str {
        match self {
            Self::DirectObject { key, .. } => key.as_str(),
            Self::DirEntry { prefix, .. } => prefix.as_str(),
        }
    }
}

fn build_namespace_entries(
    bucket: &VersionedBucket,
    prefix: &str,
    delimiter: Option<&str>,
) -> Vec<NamespaceEntry> {
    let delim = delimiter.filter(|d| !d.is_empty());
    let mut direct_objects: BTreeMap<String, bool> = BTreeMap::new();
    let mut dir_children: BTreeMap<String, Vec<RawChildEntry>> = BTreeMap::new();

    for (key, history) in bucket.keys.range(prefix.to_string()..) {
        if !key.starts_with(prefix) {
            break;
        }
        let Some(latest) = history.versions.last() else {
            continue;
        };
        if let Some(d) = delim
            && let Some(cp) = folded_listing_prefix(key, prefix, d)
        {
            if key == cp && !latest.is_delete_marker {
                direct_objects.insert(key.clone(), false);
            } else {
                dir_children
                    .entry(cp.to_owned())
                    .or_default()
                    .push(RawChildEntry {
                        key: key.clone(),
                        is_delete_marker: latest.is_delete_marker,
                    });
            }
        } else {
            direct_objects.insert(key.clone(), latest.is_delete_marker);
        }
    }

    let mut entries = Vec::with_capacity(direct_objects.len() + dir_children.len());
    for (key, is_delete_marker) in &direct_objects {
        entries.push(NamespaceEntry::DirectObject {
            key: key.clone(),
            is_delete_marker: *is_delete_marker,
        });
    }
    for (cp, children) in dir_children {
        if direct_objects.contains_key(&cp) {
            continue;
        }
        entries.push(NamespaceEntry::DirEntry {
            prefix: cp,
            children,
        });
    }
    entries.sort_by(|a, b| a.sort_key().cmp(b.sort_key()));
    entries
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum VisibleCandidate {
    Object(String),
    CommonPrefix(String),
}

impl VisibleCandidate {
    fn name(&self) -> &str {
        match self {
            Self::Object(name) | Self::CommonPrefix(name) => name.as_str(),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct ListObjectsV2Info {
    is_truncated: bool,
    continuation_token: Option<String>,
    next_continuation_token: Option<String>,
    objects: Vec<String>,
    prefixes: Vec<String>,
}

#[derive(Clone, Debug)]
struct ListV1Request<'a> {
    prefix: &'a str,
    delimiter: Option<&'a str>,
    marker: Option<&'a str>,
    max_keys: usize,
    scan_budget: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ListV1Response {
    contents: Vec<String>,
    common_prefixes: Vec<String>,
    is_truncated: bool,
    next_marker: Option<String>,
}

fn build_list_next_marker(candidates: &[VisibleCandidate]) -> Option<String> {
    candidates
        .last()
        .map(|item| escape_list_marker(item.name()))
}

fn list_objects_paginate(
    mut candidates: Vec<VisibleCandidate>,
    delimiter: Option<&str>,
    max_keys: usize,
    disk_has_more: bool,
    last_scanned_key: Option<&str>,
) -> (Vec<String>, Vec<String>, bool, Option<String>) {
    let mut is_truncated = false;
    let mut next_marker = None;

    if max_keys == 0 {
        candidates.clear();
    } else if candidates.len() > max_keys {
        is_truncated = true;
        candidates.truncate(max_keys);
        next_marker = build_list_next_marker(&candidates);
    }

    let mut objects = Vec::new();
    let mut prefixes = Vec::new();
    for item in candidates {
        match item {
            VisibleCandidate::Object(key) => objects.push(key),
            VisibleCandidate::CommonPrefix(cp) => {
                if prefixes.last() != Some(&cp) {
                    prefixes.push(cp);
                }
            }
        }
    }

    if !is_truncated && disk_has_more {
        let visible_count = objects.len() + prefixes.len();
        let should_truncate = if delimiter.is_none() {
            visible_count > 0
        } else {
            visible_count >= max_keys
        };
        if let Some(last_scanned) = last_scanned_key {
            is_truncated = true;
            next_marker = Some(escape_list_marker(last_scanned));
        } else if should_truncate {
            is_truncated = true;
            next_marker = objects
                .last()
                .or_else(|| prefixes.last())
                .map(|s| escape_list_marker(s));
        }
    }

    (objects, prefixes, is_truncated, next_marker)
}

#[allow(clippy::too_many_arguments)]
fn list_objects_generic(
    bucket: &VersionedBucket,
    prefix: &str,
    marker: Option<String>,
    delimiter: Option<String>,
    max_keys: usize,
    scan_budget: usize,
    config: ListingEngineConfig,
) -> Result<ListObjectsV2Info, String> {
    if max_keys == 0 {
        return Ok(ListObjectsV2Info::default());
    }

    let effective_limit = max_keys + 1;
    let hidden_budget = scan_budget.max(1);
    let mut opts = ListPathOptions {
        bucket: bucket.name.clone(),
        prefix: prefix.to_owned(),
        separator: delimiter.clone(),
        marker,
        ..Default::default()
    };
    opts.parse_object_marker()?;

    let stream = build_namespace_entries(bucket, prefix, delimiter.as_deref());
    let floor_marker = if opts.scan_marker {
        opts.logical_marker.as_deref()
    } else {
        opts.marker.as_deref()
    };

    let mut candidates: Vec<VisibleCandidate> = Vec::new();
    let mut hidden_entries = 0usize;
    let mut last_skipped_entry: Option<String> = None;
    let mut last_scanned_entry: Option<String> = None;
    let mut limit_reached = false;

    'walk: for entry in &stream {
        match entry {
            NamespaceEntry::DirectObject {
                key,
                is_delete_marker,
            } => {
                if opts
                    .marker
                    .as_deref()
                    .is_some_and(|after| key.as_str() <= after)
                {
                    continue;
                }
                if *is_delete_marker {
                    hidden_entries += 1;
                    last_skipped_entry = Some(key.clone());
                    last_scanned_entry = Some(key.clone());
                    if hidden_entries >= hidden_budget {
                        limit_reached = true;
                        break 'walk;
                    }
                    continue;
                }
                last_scanned_entry = Some(key.clone());
                candidates.push(VisibleCandidate::Object(key.clone()));
                if candidates.len() >= effective_limit {
                    limit_reached = true;
                    break 'walk;
                }
            }
            NamespaceEntry::DirEntry {
                prefix: cp,
                children,
            } => {
                // Production `forward_past` (`local.rs:17854`, `list_objects.rs:1578, 2849`):
                // prune `entry <= after` UNLESS `is_dir && pending_prefix == Some(entry)`.
                let allow_pending = config.preserve_pending_prefix
                    && opts.pending_prefix.as_deref() == Some(cp.as_str());
                if opts
                    .marker
                    .as_deref()
                    .is_some_and(|after| cp.as_str() <= after)
                    && !allow_pending
                {
                    continue;
                }

                let mut emitted_this_cp = floor_marker.is_some_and(|m| cp.as_str() <= m);
                for child in children {
                    if opts
                        .marker
                        .as_deref()
                        .is_some_and(|after| child.key.as_str() <= after)
                    {
                        continue;
                    }
                    if child.is_delete_marker {
                        hidden_entries += 1;
                        last_skipped_entry = Some(child.key.clone());
                        last_scanned_entry = Some(child.key.clone());
                        if hidden_entries >= hidden_budget {
                            limit_reached = true;
                            break 'walk;
                        }
                        continue;
                    }
                    last_scanned_entry = Some(child.key.clone());
                    if !emitted_this_cp {
                        emitted_this_cp = true;
                        candidates.push(VisibleCandidate::CommonPrefix(cp.clone()));
                        if candidates.len() >= effective_limit {
                            limit_reached = true;
                            break 'walk;
                        }
                    }
                }
            }
        }
    }

    let disk_has_more = limit_reached;
    let last_scanned_key = last_scanned_entry
        .as_deref()
        .into_iter()
        .chain(last_skipped_entry.as_deref())
        .max()
        .map(str::to_owned);
    let skipped_hidden_entries = last_skipped_entry.is_some();
    let has_lookahead = candidates.len() > max_keys;

    let (objects, prefixes, is_truncated, mut next_marker) = list_objects_paginate(
        candidates,
        delimiter.as_deref(),
        max_keys,
        disk_has_more,
        last_scanned_key.as_deref(),
    );
    if is_truncated
        && !has_lookahead
        && skipped_hidden_entries
        && delimiter.as_deref().is_some_and(|d| !d.is_empty())
        && let Some(after) = last_scanned_key.as_deref()
    {
        next_marker = Some(encode_listing_scan_marker(
            &opts, after, &objects, &prefixes,
        )?);
    }

    Ok(ListObjectsV2Info {
        is_truncated,
        continuation_token: None,
        next_continuation_token: next_marker,
        objects,
        prefixes,
    })
}

#[allow(clippy::too_many_arguments)]
fn inner_list_objects_v2(
    bucket: &VersionedBucket,
    prefix: &str,
    continuation_token: Option<String>,
    delimiter: Option<String>,
    max_keys: usize,
    start_after: Option<String>,
    scan_budget: usize,
    config: ListingEngineConfig,
) -> Result<ListObjectsV2Info, String> {
    let marker = if continuation_token.is_none() {
        start_after.as_deref().map(escape_list_marker)
    } else {
        continuation_token.clone()
    };
    let mut info = list_objects_generic(
        bucket,
        prefix,
        marker,
        delimiter,
        max_keys,
        scan_budget,
        config,
    )?;
    info.continuation_token = continuation_token;
    Ok(info)
}

/// Exact mirror of `rustfs/src/app/bucket_usecase/list_objects.rs::list_objects_next_marker`.
fn list_objects_next_marker(info: &ListObjectsV2Info, cursor: Option<&str>) -> Option<String> {
    if !info.is_truncated {
        return None;
    }
    if let Some(cursor) = cursor {
        let key = cursor
            .strip_suffix(LIST_RETURN_ESCAPE_SUFFIX)
            .filter(|key| {
                key.rfind(LIST_CACHE_MARKER_PREFIX)
                    .is_some_and(|start| key[start..].contains(']'))
                    && !is_v1_passthrough_cursor(key)
            })
            .unwrap_or(cursor);
        return Some(key.to_owned());
    }
    let last_key = info.objects.iter().rev().find(|name| !name.is_empty());
    last_key
        .into_iter()
        .chain(info.prefixes.last())
        .max()
        .cloned()
}

fn execute_list_objects_v1_with_config(
    bucket: &VersionedBucket,
    req: &ListV1Request<'_>,
    config: ListingEngineConfig,
) -> Result<ListV1Response, String> {
    if req.max_keys == 0 {
        return Ok(ListV1Response {
            contents: Vec::new(),
            common_prefixes: Vec::new(),
            is_truncated: false,
            next_marker: None,
        });
    }

    let v1_marker_resumes_scan = config.v1_passthrough_enabled
        && req.marker.is_some_and(|marker| {
            is_v1_passthrough_cursor(marker)
                && (!config.v1_scope_check_enabled
                    || marker_resumes_scan(&bucket.name, req.prefix, req.delimiter, marker))
        });
    let (continuation_token, start_after) = if v1_marker_resumes_scan {
        (req.marker.map(str::to_owned), None)
    } else {
        (None, req.marker.map(str::to_owned))
    };

    let info = inner_list_objects_v2(
        bucket,
        req.prefix,
        continuation_token,
        req.delimiter.map(str::to_owned),
        req.max_keys,
        start_after,
        req.scan_budget,
        config,
    )?;

    let page_has_entries = !info.objects.is_empty() || !info.prefixes.is_empty();
    let next_marker = if req.delimiter.is_some() || !page_has_entries {
        list_objects_next_marker(&info, info.next_continuation_token.as_deref())
    } else {
        None
    };

    Ok(ListV1Response {
        contents: info.objects,
        common_prefixes: info.prefixes,
        is_truncated: info.is_truncated,
        next_marker,
    })
}

/// Count unescaped `[rustfs_cache:v2,scan:1,payload:...]` tags in `marker`.
///
/// A marker ending in `[rustfs_cache:v2,return:]` is an escaped literal key
/// (not an active scan cursor), so its unescaped scan-tag count is `0`.
/// Literal cache-shaped prefixes such as `[rustfs_cache:v2,dir/` contain zero
/// `scan:1` tags and never inflate this count.
fn count_unescaped_scan_tags(marker: &str) -> usize {
    if marker.ends_with(LIST_RETURN_ESCAPE_SUFFIX) {
        return 0;
    }
    let mut count = 0usize;
    let mut rest = marker;
    while let Some(pos) = rest.find(SCAN_MARKER_PREFIX) {
        let from_tag = &rest[pos..];
        if let Some(end_rel) = from_tag.find(']') {
            count += 1;
            rest = &from_tag[end_rel + 1..];
        } else {
            break;
        }
    }
    count
}

fn decode_raw_scan_tag_payload(tag: &str) -> Result<ScanCursorPayload, String> {
    let encoded = tag
        .strip_prefix(SCAN_MARKER_PREFIX)
        .and_then(|rest| rest.strip_suffix(']'))
        .ok_or_else(scan_cursor_error)?;
    let bytes = b64_url_safe_no_pad_decode(encoded)?;
    serde_json::from_slice(&bytes).map_err(|_| scan_cursor_error())
}

fn extract_nested_scan_layers(marker: &str) -> Vec<ScanCursorPayload> {
    let mut layers = Vec::new();
    let mut rest = marker;
    while let Some(pos) = rest.find(SCAN_MARKER_PREFIX) {
        let from_tag = &rest[pos..];
        if let Some(end_rel) = from_tag.find(']') {
            let tag = &from_tag[..=end_rel];
            if let Ok(payload) = decode_raw_scan_tag_payload(tag) {
                layers.push(payload);
            }
            rest = &from_tag[end_rel + 1..];
        } else {
            break;
        }
    }
    layers
}

#[derive(Debug)]
struct PaginationSummary {
    contents: Vec<String>,
    common_prefixes: Vec<String>,
    pages: usize,
    scan_cursor_pages: usize,
    return_escaped_pages: usize,
    max_marker_len: usize,
    cursors_strictly_advanced: bool,
    no_rewrap_nesting: bool,
    wire_format_exact: bool,
    observed_scan_cursors: Vec<ScanCursorPayload>,
    first_wire_scan_cursor: Option<String>,
    terminated: bool,
}

fn paginate_v1_with_config(
    bucket: &VersionedBucket,
    prefix: &str,
    delimiter: Option<&str>,
    initial_marker: Option<&str>,
    max_keys: usize,
    scan_budget: usize,
    config: ListingEngineConfig,
) -> Result<PaginationSummary, String> {
    let mut marker: Option<String> = initial_marker.map(str::to_owned);
    let mut contents = Vec::new();
    let mut common_prefixes = Vec::new();
    let mut pages = 0usize;
    let mut scan_cursor_pages = 0usize;
    let mut return_escaped_pages = 0usize;
    let mut max_marker_len = 0usize;
    let mut prev_cursor: Option<ScanCursorPayload> = None;
    let mut cursors_strictly_advanced = true;
    let mut no_rewrap_nesting = true;
    let mut wire_format_exact = true;
    let mut observed_scan_cursors = Vec::new();
    let mut first_wire_scan_cursor = None;
    let mut terminated = false;

    for _ in 0..MAX_FIXED_PAGES {
        pages += 1;
        let resp = execute_list_objects_v1_with_config(
            bucket,
            &ListV1Request {
                prefix,
                delimiter,
                marker: marker.as_deref(),
                max_keys,
                scan_budget,
            },
            config,
        )?;
        let last_content_key = resp.contents.last().cloned();
        contents.extend(resp.contents);
        common_prefixes.extend(resp.common_prefixes);

        if !resp.is_truncated {
            terminated = resp.next_marker.is_none();
            break;
        }

        let from_server_next_marker = resp.next_marker.is_some();
        let next = match resp.next_marker {
            Some(nm) => nm,
            None if delimiter.is_none() => last_content_key.ok_or_else(|| {
                "truncated undelimited response had neither NextMarker nor Contents".to_string()
            })?,
            None => return Err("truncated delimited response missing NextMarker".to_string()),
        };

        if from_server_next_marker {
            max_marker_len = max_marker_len.max(next.len());
            if next.ends_with(LIST_RETURN_ESCAPE_SUFFIX) {
                return_escaped_pages += 1;
            } else if has_trailing_listing_scan_tag(&next) {
                scan_cursor_pages += 1;
                first_wire_scan_cursor.get_or_insert_with(|| next.clone());
                if count_unescaped_scan_tags(&next) != 1 {
                    no_rewrap_nesting = false;
                }
                let (start, payload) = decode_scan_cursor_wire(&next)?;
                let encoded_part = next[start..]
                    .strip_prefix(SCAN_MARKER_PREFIX)
                    .and_then(|s| s.strip_suffix(']'))
                    .unwrap_or("");
                if next.len() > MAX_SCAN_MARKER_BYTES
                    || payload.fallback.as_deref().unwrap_or_default() != &next[..start]
                    || encoded_part.contains('=')
                    || encoded_part.contains('+')
                    || encoded_part.contains('/')
                {
                    wire_format_exact = false;
                }
                if payload
                    .fallback
                    .as_deref()
                    .is_some_and(|fb| count_unescaped_scan_tags(fb) != 0)
                {
                    no_rewrap_nesting = false;
                }
                if let Some(ref prev) = prev_cursor {
                    let advanced = payload.after > prev.after
                        && payload.fallback.as_deref().unwrap_or_default()
                            >= prev.fallback.as_deref().unwrap_or_default();
                    if !advanced {
                        cursors_strictly_advanced = false;
                    }
                }
                observed_scan_cursors.push(payload.clone());
                prev_cursor = Some(payload);
            } else if count_unescaped_scan_tags(&next) != 0 {
                no_rewrap_nesting = false;
            }
        }
        marker = Some(next);
    }

    Ok(PaginationSummary {
        contents,
        common_prefixes,
        pages,
        scan_cursor_pages,
        return_escaped_pages,
        max_marker_len,
        cursors_strictly_advanced,
        no_rewrap_nesting,
        wire_format_exact,
        observed_scan_cursors,
        first_wire_scan_cursor,
        terminated,
    })
}

fn paginate_fixed(
    bucket: &VersionedBucket,
    prefix: &str,
    delimiter: Option<&str>,
    max_keys: usize,
    scan_budget: usize,
) -> Result<PaginationSummary, String> {
    paginate_v1_with_config(
        bucket,
        prefix,
        delimiter,
        None,
        max_keys,
        scan_budget,
        ListingEngineConfig::default(),
    )
}

fn build_issue_10053_bucket(delete_marker_count: usize) -> VersionedBucket {
    let mut bucket = VersionedBucket::new("synology");
    bucket.put_object("p/A/x");
    for idx in 0..delete_marker_count {
        let key = format!("p/C/@dm/{idx:05}");
        if idx.is_multiple_of(3) {
            bucket.put_object(&key);
        }
        bucket.delete_object(key);
    }
    bucket.put_object("p/C/live1");
    bucket.put_object("p/C/live2");
    bucket.put_object("p/G/y");
    bucket
}

#[derive(Debug)]
struct PassthroughDisabledSummary {
    terminated: bool,
    marker_lengths: Vec<usize>,
    unescaped_scan_tag_counts: Vec<usize>,
    all_layers_stuck_at_same_after_and_prefix: bool,
    each_layer_rewraps_previous_cursor_in_fallback: bool,
    exponential_growth: bool,
}

/// Runs the **same** V1 -> V2 -> store state machine with
/// `v1_passthrough_enabled: false`, reproducing the exact `#10053` bug:
/// V1 passes `<fallback>[rustfs_cache:v2,scan:1,payload:...]` to V2 `start_after`,
/// `escape_list_marker` appends `[rustfs_cache:v2,return:]`, `parse_marker` strips
/// `[rustfs_cache:v2,return:]`, and the walker restarts from `<fallback>[...]`
/// and stuffs the entire previous cursor into the new cursor's `fallback`.
fn run_v1_passthrough_disabled_negative_control(
    bucket: &VersionedBucket,
    max_keys: usize,
    scan_budget: usize,
    steps: usize,
) -> Result<PassthroughDisabledSummary, String> {
    let buggy_config = ListingEngineConfig {
        v1_passthrough_enabled: false,
        ..ListingEngineConfig::default()
    };
    let mut marker: Option<String> = None;
    let mut wire_markers = Vec::new();
    let mut marker_lengths = Vec::new();
    let mut unescaped_scan_tag_counts = Vec::new();
    let mut terminated = false;
    let mut final_marker = String::new();

    for _ in 0..steps {
        let resp = execute_list_objects_v1_with_config(
            bucket,
            &ListV1Request {
                prefix: "p/",
                delimiter: Some("/"),
                marker: marker.as_deref(),
                max_keys,
                scan_budget,
            },
            buggy_config,
        )?;
        if !resp.is_truncated {
            terminated = true;
            break;
        }
        let next = resp
            .next_marker
            .ok_or_else(|| "truncated response missing NextMarker".to_string())?;
        marker_lengths.push(next.len());
        unescaped_scan_tag_counts.push(count_unescaped_scan_tags(&next));
        wire_markers.push(next.clone());
        final_marker = next.clone();
        marker = Some(next);
    }

    let layers = extract_nested_scan_layers(&final_marker);
    let stuck = layers.len() == steps
        && layers.iter().all(|layer| {
            layer.after == layers[0].after && layer.pending_prefix == layers[0].pending_prefix
        });
    let rewrapped_in_fallback =
        layers.len() == steps
            && layers.iter().enumerate().skip(1).all(|(idx, layer)| {
                layer.fallback.as_deref() == Some(wire_markers[idx - 1].as_str())
            });
    let exponential_growth = marker_lengths.len() >= 6
        && marker_lengths
            .windows(2)
            .skip(1)
            .all(|pair| pair[1] > pair[0] * 2);

    Ok(PassthroughDisabledSummary {
        terminated,
        marker_lengths,
        unescaped_scan_tag_counts,
        all_layers_stuck_at_same_after_and_prefix: stuck,
        each_layer_rewraps_previous_cursor_in_fallback: rewrapped_in_fallback,
        exponential_growth,
    })
}

fn hex_bytes(bytes: impl AsRef<[u8]>) -> String {
    bytes
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Reconstructs a `VersionedBucket` from live `SimCluster` quorum metadata reads
/// (`inspect_object_state` across `known_keys`), failing closed on sub-quorum.
async fn snapshot_bucket_from_sim_cluster(
    cluster: &SimCluster,
    via_node: &str,
    bucket_name: &str,
    known_keys: &[String],
) -> Result<VersionedBucket, StoreError> {
    let mut bucket = VersionedBucket::new(bucket_name);
    for key in known_keys {
        if let Some(meta) = cluster
            .inspect_object_state(via_node, bucket_name, key)
            .await?
        {
            if meta.is_delete_marker {
                bucket.delete_object(key.clone());
            } else {
                bucket.put_object(key.clone());
            }
        }
    }
    Ok(bucket)
}

#[derive(Debug)]
struct SimClusterListingOutcome {
    ops: u64,
    ok: bool,
    degraded_offline: usize,
    subquorum_offline: usize,
    scan_cursor_pages: usize,
    rpc_events: usize,
    durable_hash: String,
}

async fn exercise_live_sim_cluster_listing(
    topology: TopologySpec,
    seed: u64,
    oracle: &mut ConsistencyOracle,
) -> SimClusterListingOutcome {
    let cluster = SimCluster::new(topology, seed);
    let nodes = cluster.topology.node_ids();
    let slots = cluster.drive_slots();
    let bucket = "synology-sim";
    let mut ops = 0u64;
    let mut seeded_keys = Vec::new();

    // Seed live keys and delete-marker runs across rotating coordinator nodes.
    let live_initial = [
        ("p/A/x", b"payload-p-a-x".as_slice()),
        ("p/C/live1", b"payload-p-c-live1".as_slice()),
        ("p/C/live2", b"payload-p-c-live2".as_slice()),
        ("p/G/y", b"payload-p-g-y".as_slice()),
    ];
    for (idx, (key, payload)) in live_initial.iter().enumerate() {
        let via = &nodes[idx % nodes.len()];
        let full = format!("{bucket}/{key}");
        let hash = oracle.record_submitted_payload(&full, payload);
        let put = cluster
            .put_object(via, bucket, key, payload, PutConditions::default())
            .await
            .expect("seed live object on SimCluster");
        oracle.record_acked_put(&full, put.generation, put.version_id, hash);
        seeded_keys.push((*key).to_owned());
        ops += 1;
    }

    for idx in 0..18usize {
        let via = &nodes[idx % nodes.len()];
        let key = format!("p/C/@dm/{idx:04}");
        let full = format!("{bucket}/{key}");
        if idx.is_multiple_of(4) {
            let body = format!("ephemeral-{idx}").into_bytes();
            let hash = oracle.record_submitted_payload(&full, &body);
            let put = cluster
                .put_object(via, bucket, &key, &body, PutConditions::default())
                .await
                .expect("seed pre-delete object on SimCluster");
            oracle.record_acked_put(&full, put.generation, put.version_id, hash);
            ops += 1;
        }
        let del = cluster
            .delete_object(via, bucket, &key)
            .await
            .expect("seed delete marker under p/C/");
        oracle.record_acked_delete(&full, del.generation, del.version_id);
        seeded_keys.push(key);
        ops += 1;
    }

    for idx in 0..8usize {
        let via = &nodes[(idx + 1) % nodes.len()];
        let key = format!("p/D/@dm/{idx:04}");
        let full = format!("{bucket}/{key}");
        let del = cluster
            .delete_object(via, bucket, &key)
            .await
            .expect("seed all-DM prefix delete marker under p/D/");
        oracle.record_acked_delete(&full, del.generation, del.version_id);
        seeded_keys.push(key);
        ops += 1;
    }

    // Degrade the maximum number of drives while retaining authoritative quorum
    // (`healthy >= write_quorum` for unambiguous delete-marker resolution).
    let degraded_offline = topology.total_drives.saturating_sub(topology.write_quorum);
    for (node_id, drive_idx, _) in slots.iter().take(degraded_offline) {
        cluster.set_drive_offline(node_id, *drive_idx, true);
    }

    if degraded_offline > 0 {
        let deg_dm = "p/D/@dm/degraded".to_owned();
        let deg_dm_full = format!("{bucket}/{deg_dm}");
        let del = cluster
            .delete_object(&nodes[0], bucket, &deg_dm)
            .await
            .expect("degraded delete marker commit");
        oracle.record_acked_delete(&deg_dm_full, del.generation, del.version_id);
        seeded_keys.push(deg_dm);

        let deg_live = "p/G/degraded_live".to_owned();
        let deg_live_full = format!("{bucket}/{deg_live}");
        let deg_payload = b"degraded-live-payload";
        let hash = oracle.record_submitted_payload(&deg_live_full, deg_payload);
        let put = cluster
            .put_object(
                &nodes[0],
                bucket,
                &deg_live,
                deg_payload,
                PutConditions::default(),
            )
            .await
            .expect("degraded live object commit");
        oracle.record_acked_put(&deg_live_full, put.generation, put.version_id, hash);
        seeded_keys.push(deg_live);
        ops += 2;
    }

    let reader_node = &nodes[nodes.len() - 1];
    let live_listed = cluster
        .list_objects(reader_node, bucket)
        .await
        .expect("degraded quorum list_objects must succeed");
    oracle.check_acked_listing(bucket, &live_listed);

    let got_live = cluster
        .get_object(reader_node, bucket, "p/C/live1")
        .await
        .expect("degraded quorum get_object on p/C/live1");
    oracle.check_get_result(&format!("{bucket}/p/C/live1"), &got_live);
    let dm_not_found = cluster
        .get_object(reader_node, bucket, "p/C/@dm/0000")
        .await;
    if matches!(dm_not_found, Err(StoreError::NotFound(_))) {
        oracle.check_read_not_found(&format!("{bucket}/p/C/@dm/0000"));
    }
    ops += 3;

    let degraded_snapshot =
        snapshot_bucket_from_sim_cluster(&cluster, reader_node, bucket, &seeded_keys)
            .await
            .expect("degraded quorum metadata snapshot");
    let degraded_v1 = paginate_fixed(&degraded_snapshot, "p/", Some("/"), 1, 5)
        .expect("V1 pagination over degraded SimCluster snapshot");
    let degraded_v1_ok = degraded_v1.terminated
        && degraded_v1.common_prefixes == vec!["p/A/", "p/C/", "p/G/"]
        && degraded_v1.contents.is_empty()
        && degraded_v1.scan_cursor_pages >= 4
        && degraded_v1.cursors_strictly_advanced
        && degraded_v1.no_rewrap_nesting
        && degraded_v1.wire_format_exact;

    // Exceed the listing read floor (`healthy < read_quorum`): RustFS fails the
    // page closed (`ReadQuorumNotMet`) rather than returning an incomplete listing.
    let subquorum_offline = (topology.total_drives - topology.read_quorum) + 1;
    for (node_id, drive_idx, _) in slots.iter().take(subquorum_offline) {
        cluster.set_drive_offline(node_id, *drive_idx, true);
    }
    let subquorum_list = cluster.list_objects(&nodes[0], bucket).await;
    let subquorum_inspect =
        snapshot_bucket_from_sim_cluster(&cluster, &nodes[0], bucket, &seeded_keys).await;
    let subquorum_failed_closed =
        matches!(subquorum_list, Err(StoreError::ReadQuorumNotMet { .. }))
            && matches!(subquorum_inspect, Err(StoreError::ReadQuorumNotMet { .. }));
    ops += 2;

    cluster.heal_infrastructure();
    for key in &seeded_keys {
        let _ = cluster.heal_object(&nodes[0], bucket, key).await;
    }
    cluster.sweep_tmp_orphans(&nodes[0]).await;
    let convergence_errors = cluster
        .verify_cluster_convergence(bucket, &seeded_keys)
        .await;
    for err in &convergence_errors {
        oracle.record_violation("list_v1_sim_cluster_convergence", bucket, err.clone());
    }

    let ok = degraded_v1_ok
        && matches!(dm_not_found, Err(StoreError::NotFound(_)))
        && subquorum_failed_closed
        && convergence_errors.is_empty();
    let rpc_events = cluster.network.trace_snapshot().len();
    let durable_hash = hex_bytes(cluster.all_durable_state_hash());

    SimClusterListingOutcome {
        ops,
        ok,
        degraded_offline,
        subquorum_offline,
        scan_cursor_pages: degraded_v1.scan_cursor_pages,
        rpc_events,
        durable_hash,
    }
}

pub(crate) const REQUIRED_PROBES: &[&str] = &[
    "list_v1.issue_10053_resumes_and_terminates_with_expected_prefixes",
    "list_v1.scan_cursor_advances_strictly_without_nesting_and_stays_bounded",
    "list_v1.all_delete_marker_prefix_omitted_across_cursor_pages",
    "list_v1.dash_delimiter_resumes_and_preserves_direct_keys",
    "list_v1.literal_cache_and_scan_shaped_keys_and_10256_scope_routing",
    "list_v1.cache_shaped_prefix_with_2000_delete_markers_no_false_positive",
    "list_v1.pending_prefix_preserves_dir_entry_and_clears_at_fallback_boundary",
    "list_v1.v1_passthrough_disabled_reproduces_exact_10053_rewrap_bug",
    "list_v1.sim_cluster_quorum_degraded_listing_and_subquorum_floor",
];

/// G31. Models ListObjects V1 delimiter pagination over delete-marker-heavy prefixes
/// (`rustfs/rustfs#10053`, `#10256`), verifying exact URL-safe unpadded base64
/// `<fallback>[rustfs_cache:v2,scan:1,payload:...]` wire format, `16 KiB` size bound,
/// `pending_prefix` directory-entry boundary preservation, literal & cross-scope
/// `#10256` marker routing, true `#10053` `v1_passthrough_enabled = false` negative
/// control, and live `SimCluster` degraded-quorum reads across topologies.
pub(crate) async fn run_list_objects_v1_marker_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    for &probe_id in REQUIRED_PROBES {
        probes.register_must_hit(probe_id, AssertionKind::Always);
    }

    let rng = SimRng::from_seed(seed).fork("list-objects-v1-marker");
    let max_keys = 1 + (rng.next_u64() % 3) as usize;
    let scan_budget = 250 + (rng.next_u64() % 250) as usize;
    let delete_marker_count = 1900 + (rng.next_u64() % 201) as usize;

    // 1. Primary #10053 repro + 16 KiB marker size bound verification.
    let issue_bucket = build_issue_10053_bucket(delete_marker_count);
    let primary = paginate_fixed(&issue_bucket, "p/", Some("/"), max_keys, scan_budget)
        .expect("primary #10053 pagination");
    let oversized_marker = format!(
        "p/A/[rustfs_cache:v2,scan:1,payload:{}]",
        "A".repeat(MAX_SCAN_MARKER_BYTES)
    );
    let mut oversized_opts = ListPathOptions {
        bucket: "synology".to_owned(),
        prefix: "p/".to_owned(),
        separator: Some("/".to_owned()),
        marker: Some(oversized_marker.clone()),
        ..Default::default()
    };
    let size_bound_enforced = oversized_marker.len() > MAX_SCAN_MARKER_BYTES
        && oversized_opts.parse_object_marker().is_err()
        && !marker_resumes_scan("synology", "p/", Some("/"), &oversized_marker);

    let primary_ok = primary.terminated
        && primary.common_prefixes == vec!["p/A/", "p/C/", "p/G/"]
        && primary.contents.is_empty()
        && primary.scan_cursor_pages >= 3
        && primary.wire_format_exact;
    let cursor_bounded_ok = primary.cursors_strictly_advanced
        && primary.no_rewrap_nesting
        && primary.max_marker_len <= MAX_FIXED_MARKER_BYTES
        && size_bound_enforced;

    probes.always(
        "list_v1.issue_10053_resumes_and_terminates_with_expected_prefixes",
        primary_ok,
        json!({
            "max_keys": max_keys,
            "scan_budget": scan_budget,
            "delete_markers": delete_marker_count,
            "pages": primary.pages,
            "scan_cursor_pages": primary.scan_cursor_pages,
            "wire_format_exact": primary.wire_format_exact,
            "common_prefixes": primary.common_prefixes,
        }),
    );
    probes.always(
        "list_v1.scan_cursor_advances_strictly_without_nesting_and_stays_bounded",
        cursor_bounded_ok,
        json!({
            "max_marker_len": primary.max_marker_len,
            "limit": MAX_FIXED_MARKER_BYTES,
            "max_wire_limit": MAX_SCAN_MARKER_BYTES,
            "size_bound_enforced": size_bound_enforced,
            "strictly_advanced": primary.cursors_strictly_advanced,
            "no_rewrap_nesting": primary.no_rewrap_nesting,
        }),
    );
    if !primary_ok || !cursor_bounded_ok {
        oracle.record_violation(
            "list_v1_issue_10053",
            "p/",
            "ListObjects V1 failed to advance scan cursor cleanly to [p/A/, p/C/, p/G/]",
        );
    }

    // 2. All-delete-marker prefixes (middle + trailing) must never materialize as CommonPrefixes.
    let mut dm_only_bucket = VersionedBucket::new("dm-only");
    dm_only_bucket.put_object("p/A/x");
    for idx in 0..900usize {
        dm_only_bucket.delete_object(format!("p/D/dm-{idx:05}"));
    }
    dm_only_bucket.put_object("p/G/y");
    for idx in 0..600usize {
        dm_only_bucket.delete_object(format!("p/Z/dm-{idx:05}"));
    }
    let dm_only = paginate_fixed(&dm_only_bucket, "p/", Some("/"), max_keys, scan_budget)
        .expect("all-delete-marker prefix pagination");
    let dm_only_ok = dm_only.terminated
        && dm_only.common_prefixes == vec!["p/A/", "p/G/"]
        && dm_only.contents.is_empty()
        && dm_only.scan_cursor_pages >= 2
        && dm_only.cursors_strictly_advanced
        && dm_only.no_rewrap_nesting
        && dm_only.wire_format_exact
        && dm_only.max_marker_len <= MAX_FIXED_MARKER_BYTES;
    probes.always(
        "list_v1.all_delete_marker_prefix_omitted_across_cursor_pages",
        dm_only_ok,
        json!({
            "pages": dm_only.pages,
            "scan_cursor_pages": dm_only.scan_cursor_pages,
            "common_prefixes": dm_only.common_prefixes,
        }),
    );
    if !dm_only_ok {
        oracle.record_violation(
            "list_v1_all_dm_prefix",
            "p/D/",
            "all-delete-marker prefix appeared in CommonPrefixes or cursor failed",
        );
    }

    // 3. '-' delimiter case with direct key + delete-marker-heavy common prefix + all-DM prefix.
    let mut dash_bucket = VersionedBucket::new("dash-delim");
    dash_bucket.put_object("p/A-x");
    for idx in 0..900usize {
        dash_bucket.delete_object(format!("p/C-dm-{idx:05}"));
    }
    dash_bucket.put_object("p/C-live1");
    dash_bucket.put_object("p/C-live2");
    dash_bucket.put_object("p/D");
    for idx in 0..600usize {
        dash_bucket.delete_object(format!("p/E-dm-{idx:05}"));
    }
    dash_bucket.put_object("p/G-y");
    let dash = paginate_fixed(&dash_bucket, "p/", Some("-"), max_keys, scan_budget)
        .expect("dash delimiter pagination");
    let dash_ok = dash.terminated
        && dash.common_prefixes == vec!["p/A-", "p/C-", "p/G-"]
        && dash.contents == vec!["p/D"]
        && dash.scan_cursor_pages >= 2
        && dash.cursors_strictly_advanced
        && dash.no_rewrap_nesting
        && dash.wire_format_exact
        && dash.max_marker_len <= MAX_FIXED_MARKER_BYTES;
    probes.always(
        "list_v1.dash_delimiter_resumes_and_preserves_direct_keys",
        dash_ok,
        json!({
            "pages": dash.pages,
            "common_prefixes": dash.common_prefixes,
            "contents": dash.contents,
        }),
    );
    if !dash_ok {
        oracle.record_violation(
            "list_v1_dash_delimiter",
            "p/",
            "dash delimiter pagination dropped keys or leaked all-delete-marker prefix",
        );
    }

    // 4. Exact literal key suffix escaping + V1 outer-tag stripping + #10256 scope routing.
    let mut literal_bucket = VersionedBucket::new("literal-cache-keys");
    literal_bucket.put_object("[rustfs_cache:v2,alpha");
    literal_bucket.put_object("[rustfs_cache:v2,dir/leaf");
    literal_bucket.put_object("[rustfs_cache:v2,return:nested]");
    literal_bucket.put_object("[rustfs_cache:v2,scan:1,payload:bogus]");
    literal_bucket.put_object("lit_02[rustfs_cache:v1,return:]");
    literal_bucket.put_object("lit_03[rustfs_cache:v2,id:x]suffix");
    literal_bucket.put_object("z/tail");
    let literal_delim = paginate_fixed(&literal_bucket, "", Some("/"), 1, scan_budget)
        .expect("delimited literal cache-shaped key pagination");

    let mut undelim_bucket = VersionedBucket::new("literal-undelim");
    let expected_undelim = vec![
        "lit/01".to_owned(),
        "lit/02[rustfs_cache:v1,return:]".to_owned(),
        "lit/03[rustfs_cache:v2,id:x]suffix".to_owned(),
        "lit/04[rustfs_cache:v2,scan:1,payload:literal]".to_owned(),
        "lit/05[rustfs_cache:v2,scan:1,payload:literal][rustfs_cache:v2,return:]".to_owned(),
        "lit/06".to_owned(),
    ];
    for key in &expected_undelim {
        undelim_bucket.put_object(key.clone());
    }
    let literal_undelim = paginate_fixed(&undelim_bucket, "lit/", None, 1, scan_budget)
        .expect("undelimited literal scan-shaped key pagination");

    let genuine_cursor = primary
        .first_wire_scan_cursor
        .clone()
        .expect("primary run must emit a genuine scan cursor");
    let tampered_cursor = "p/A/[rustfs_cache:v2,scan:1,payload:not-valid-base64!!!]";
    let tampered_resumed = paginate_v1_with_config(
        &issue_bucket,
        "p/",
        Some("/"),
        Some(tampered_cursor),
        5,
        scan_budget,
        ListingEngineConfig::default(),
    )
    .expect("tampered V1 scan-shaped marker must route as literal key");

    let mut other_bucket = build_issue_10053_bucket(50);
    other_bucket.name = "other-bucket".to_owned();
    let cross_bucket_res = paginate_v1_with_config(
        &other_bucket,
        "p/",
        Some("/"),
        Some(&genuine_cursor),
        5,
        scan_budget,
        ListingEngineConfig::default(),
    );
    let cross_prefix_res = paginate_v1_with_config(
        &issue_bucket,
        "other/",
        Some("/"),
        Some(&genuine_cursor),
        5,
        scan_budget,
        ListingEngineConfig::default(),
    );
    let cross_delim_res = paginate_v1_with_config(
        &issue_bucket,
        "p/",
        Some("-"),
        Some(&genuine_cursor),
        5,
        scan_budget,
        ListingEngineConfig::default(),
    );
    let none_delim_res = paginate_v1_with_config(
        &issue_bucket,
        "p/",
        None,
        Some(&genuine_cursor),
        5,
        scan_budget,
        ListingEngineConfig::default(),
    );

    let mut v2_bucket = build_issue_10053_bucket(50);
    v2_bucket.put_object("p/B/after-scan-cursor");
    let v2_literal_start_after = inner_list_objects_v2(
        &v2_bucket,
        "p/",
        None,
        Some("/".to_owned()),
        10,
        Some(genuine_cursor.clone()),
        scan_budget,
        ListingEngineConfig::default(),
    )
    .expect("V2 start_after must treat scan cursor literally");
    let v2_bad_cont_token = inner_list_objects_v2(
        &issue_bucket,
        "p/",
        Some(tampered_cursor.to_owned()),
        Some("/".to_owned()),
        5,
        None,
        scan_budget,
        ListingEngineConfig::default(),
    );

    let pre_10256_cfg = ListingEngineConfig {
        v1_scope_check_enabled: false,
        ..ListingEngineConfig::default()
    };
    let pre_10256_tampered_err = paginate_v1_with_config(
        &issue_bucket,
        "p/",
        Some("/"),
        Some(tampered_cursor),
        5,
        scan_budget,
        pre_10256_cfg,
    )
    .is_err();
    let pre_10256_cross_bucket_err = paginate_v1_with_config(
        &other_bucket,
        "p/",
        Some("/"),
        Some(&genuine_cursor),
        5,
        scan_budget,
        pre_10256_cfg,
    )
    .is_err();

    let scope_checks_ok = marker_resumes_scan("synology", "p/", Some("/"), &genuine_cursor)
        && !marker_resumes_scan("other-bucket", "p/", Some("/"), &genuine_cursor)
        && !marker_resumes_scan("synology", "other/", Some("/"), &genuine_cursor)
        && !marker_resumes_scan("synology", "p/", Some("-"), &genuine_cursor)
        && !marker_resumes_scan("synology", "p/", None, &genuine_cursor)
        && !marker_resumes_scan("synology", "p/", Some("/"), tampered_cursor)
        && tampered_resumed.terminated
        && tampered_resumed.common_prefixes == vec!["p/C/", "p/G/"]
        && cross_bucket_res
            .is_ok_and(|s| s.terminated && s.common_prefixes == vec!["p/C/", "p/G/"])
        && cross_prefix_res.is_ok_and(|s| s.terminated && s.common_prefixes.is_empty())
        && cross_delim_res.is_ok_and(|s| s.terminated)
        && none_delim_res.is_ok_and(|s| s.terminated)
        && v2_literal_start_after.prefixes.iter().any(|p| p == "p/B/")
        && v2_bad_cont_token.is_err()
        && pre_10256_tampered_err
        && pre_10256_cross_bucket_err;

    let literal_ok = literal_delim.terminated
        && literal_delim.contents
            == vec![
                "[rustfs_cache:v2,alpha",
                "[rustfs_cache:v2,return:nested]",
                "[rustfs_cache:v2,scan:1,payload:bogus]",
                "lit_02[rustfs_cache:v1,return:]",
                "lit_03[rustfs_cache:v2,id:x]suffix",
            ]
        && literal_delim.common_prefixes == vec!["[rustfs_cache:v2,dir/", "z/"]
        && literal_delim.return_escaped_pages == 1
        && literal_undelim.terminated
        && literal_undelim.contents == expected_undelim
        && scope_checks_ok;

    probes.always(
        "list_v1.literal_cache_and_scan_shaped_keys_and_10256_scope_routing",
        literal_ok,
        json!({
            "delim_return_escaped_pages": literal_delim.return_escaped_pages,
            "delim_contents": literal_delim.contents,
            "undelim_count": literal_undelim.contents.len(),
            "scope_checks_ok": scope_checks_ok,
        }),
    );
    if !literal_ok {
        oracle.record_violation(
            "list_v1_literal_and_10256_scope",
            "[rustfs_cache:",
            "literal cache/scan-shaped key escaping or #10256 scope routing failed",
        );
    }

    // 5. Literal `[rustfs_cache:v2,dir/` prefix followed by 2,000 delete markers
    //    must paginate cleanly with zero false-positive nesting errors.
    let mut cache_prefix_bucket = VersionedBucket::new("cache-shaped-prefix");
    cache_prefix_bucket.put_object("[rustfs_cache:v2,dir/leaf");
    for idx in 0..2_000usize {
        cache_prefix_bucket.delete_object(format!("[rustfs_cache:v2,dm/{idx:05}"));
    }
    cache_prefix_bucket.put_object("[rustfs_cache:v2,dm/live");
    cache_prefix_bucket.put_object("z/tail");
    let cache_prefix_root =
        paginate_fixed(&cache_prefix_bucket, "", Some("/"), 2, 400).expect("cache-shaped fallback");

    let mut cache_scoped_bucket = VersionedBucket::new("cache-scoped-prefix");
    cache_scoped_bucket.put_object("[rustfs_cache:v2,dir/A/x");
    for idx in 0..2_000usize {
        cache_scoped_bucket.delete_object(format!("[rustfs_cache:v2,dir/C/@dm/{idx:05}"));
    }
    cache_scoped_bucket.put_object("[rustfs_cache:v2,dir/C/live");
    cache_scoped_bucket.put_object("[rustfs_cache:v2,dir/G/y");
    let cache_prefix_scoped = paginate_fixed(
        &cache_scoped_bucket,
        "[rustfs_cache:v2,dir/",
        Some("/"),
        2,
        400,
    )
    .expect("cache-shaped request prefix with 2,000 delete markers");

    let cache_prefix_ok = cache_prefix_root.terminated
        && cache_prefix_root.common_prefixes
            == vec!["[rustfs_cache:v2,dir/", "[rustfs_cache:v2,dm/", "z/"]
        && cache_prefix_root.scan_cursor_pages >= 4
        && cache_prefix_root.no_rewrap_nesting
        && cache_prefix_root.wire_format_exact
        && cache_prefix_root
            .observed_scan_cursors
            .iter()
            .any(|c| c.fallback.as_deref() == Some("[rustfs_cache:v2,dir/"))
        && cache_prefix_scoped.terminated
        && cache_prefix_scoped.common_prefixes
            == vec![
                "[rustfs_cache:v2,dir/A/",
                "[rustfs_cache:v2,dir/C/",
                "[rustfs_cache:v2,dir/G/",
            ]
        && cache_prefix_scoped.scan_cursor_pages >= 4
        && cache_prefix_scoped.no_rewrap_nesting
        && cache_prefix_scoped.wire_format_exact;

    probes.always(
        "list_v1.cache_shaped_prefix_with_2000_delete_markers_no_false_positive",
        cache_prefix_ok,
        json!({
            "root_pages": cache_prefix_root.pages,
            "scoped_pages": cache_prefix_scoped.pages,
            "no_rewrap_nesting": cache_prefix_root.no_rewrap_nesting && cache_prefix_scoped.no_rewrap_nesting,
        }),
    );
    if !cache_prefix_ok {
        oracle.record_violation(
            "list_v1_cache_prefix_false_positive",
            "[rustfs_cache:v2,dir/",
            "literal cache-shaped prefix before 2,000 delete markers triggered false nesting failure",
        );
    }

    // 6. Real `pending_prefix` directory-entry boundary preservation (`DirEntry("p/C/")`
    //    sorted before `"p/C/@dm/00000"`).
    let mut boundary_bucket = VersionedBucket::new("dir-boundary");
    boundary_bucket.put_object("p/A/x");
    for idx in 0..500usize {
        boundary_bucket.delete_object(format!("p/C/@dm/{idx:05}"));
    }
    boundary_bucket.put_object("p/C/live1");
    for idx in 0..500usize {
        boundary_bucket.delete_object(format!("p/C/z_dm/{idx:05}"));
    }
    boundary_bucket.put_object("p/G/y");

    let preserved = paginate_fixed(&boundary_bucket, "p/", Some("/"), 1, 400)
        .expect("preserved pending_prefix boundary pagination");
    let ignored_pending = paginate_v1_with_config(
        &boundary_bucket,
        "p/",
        Some("/"),
        None,
        1,
        400,
        ListingEngineConfig {
            preserve_pending_prefix: false,
            ..ListingEngineConfig::default()
        },
    )
    .expect("ignored pending_prefix mutant pagination");

    let saw_pending_pc_before_emission = preserved.observed_scan_cursors.iter().any(|c| {
        c.fallback.as_deref() == Some("p/A/") && c.pending_prefix.as_deref() == Some("p/C/")
    });
    let cleared_pending_once_fallback_ge_pc = preserved.observed_scan_cursors.iter().any(|c| {
        c.after.starts_with("p/C/")
            && c.fallback.as_deref().is_some_and(|fb| fb >= "p/C/")
            && c.pending_prefix.is_none()
    });
    let pending_boundary_ok = preserved.terminated
        && preserved.common_prefixes == vec!["p/A/", "p/C/", "p/G/"]
        && saw_pending_pc_before_emission
        && cleared_pending_once_fallback_ge_pc
        && ignored_pending.terminated
        && ignored_pending.common_prefixes == vec!["p/A/", "p/G/"];

    probes.always(
        "list_v1.pending_prefix_preserves_dir_entry_and_clears_at_fallback_boundary",
        pending_boundary_ok,
        json!({
            "preserved_prefixes": preserved.common_prefixes,
            "ignored_mutant_prefixes": ignored_pending.common_prefixes,
            "saw_pending_before_emission": saw_pending_pc_before_emission,
            "cleared_pending_after_emission": cleared_pending_once_fallback_ge_pc,
        }),
    );
    if !pending_boundary_ok {
        oracle.record_violation(
            "list_v1_pending_prefix_boundary",
            "p/C/",
            "pending_prefix failed to preserve DirEntry(p/C/) or failed to clear once fallback >= p/C/",
        );
    }

    // 7. True #10053 negative control (`v1_passthrough_enabled = false` on the SAME state machine).
    let rewrap =
        run_v1_passthrough_disabled_negative_control(&issue_bucket, max_keys, scan_budget, 7)
            .expect("v1_passthrough_enabled=false negative control");
    let rewrap_ok = !rewrap.terminated
        && rewrap.unescaped_scan_tag_counts == vec![1, 2, 3, 4, 5, 6, 7]
        && rewrap.all_layers_stuck_at_same_after_and_prefix
        && rewrap.each_layer_rewraps_previous_cursor_in_fallback
        && rewrap.exponential_growth
        && *rewrap.marker_lengths.last().unwrap_or(&0) > MAX_SCAN_MARKER_BYTES;

    probes.always(
        "list_v1.v1_passthrough_disabled_reproduces_exact_10053_rewrap_bug",
        rewrap_ok,
        json!({
            "terminated": rewrap.terminated,
            "unescaped_scan_tag_counts": rewrap.unescaped_scan_tag_counts,
            "marker_lengths": rewrap.marker_lengths,
            "stuck": rewrap.all_layers_stuck_at_same_after_and_prefix,
            "exponential_growth": rewrap.exponential_growth,
        }),
    );
    if !rewrap_ok {
        oracle.record_violation(
            "list_v1_passthrough_negative_control",
            "p/C/",
            "v1_passthrough_enabled=false did not reproduce exact #10053 re-wrap bug",
        );
    }

    // 8. Live `SimCluster` object/delete-marker seeding, degraded drive fault reads,
    //    sub-quorum fail-closed read floor, and heal convergence across `topology`.
    let sim = exercise_live_sim_cluster_listing(topology, seed, oracle).await;
    probes.always(
        "list_v1.sim_cluster_quorum_degraded_listing_and_subquorum_floor",
        sim.ok,
        json!({
            "topology": topology.name,
            "total_drives": topology.total_drives,
            "degraded_offline": sim.degraded_offline,
            "subquorum_offline": sim.subquorum_offline,
            "scan_cursor_pages": sim.scan_cursor_pages,
            "rpc_events": sim.rpc_events,
        }),
    );
    if !sim.ok {
        oracle.record_violation(
            "list_v1_sim_cluster_degraded",
            "synology-sim/p/",
            format!(
                "live SimCluster degraded V1 scan-cursor listing failed on topology {}",
                topology.name
            ),
        );
    }

    trace.push(format!(
        "list_v1:topo={}:drives={}:parity={}:degraded_off={}:subq_off={}:max_keys={max_keys}:scan_budget={scan_budget}:dms={delete_marker_count}:primary_pages={}:max_len={}:rewrap_len7={}:rpcs={}:fp={}",
        topology.name,
        topology.total_drives,
        topology.parity_shards,
        sim.degraded_offline,
        sim.subquorum_offline,
        primary.pages,
        primary.max_marker_len,
        rewrap.marker_lengths.last().copied().unwrap_or(0),
        sim.rpc_events,
        sim.durable_hash,
    ));

    (primary.pages
        + dm_only.pages
        + dash.pages
        + literal_delim.pages
        + literal_undelim.pages
        + cache_prefix_root.pages
        + cache_prefix_scoped.pages
        + preserved.pages
        + rewrap.marker_lengths.len()) as u64
        + sim.ops
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::topology::TopologyKind;

    #[test]
    fn url_safe_no_pad_base64_round_trips_and_rejects_padding_or_std_alphabet() {
        for len in 0..=33usize {
            let data: Vec<u8> = (0..len).map(|i| (i * 37 + 0xfb) as u8).collect();
            let encoded = b64_url_safe_no_pad_encode(&data);
            assert!(!encoded.contains('='), "must not emit '=' padding");
            assert!(!encoded.contains('+'), "must not emit '+'");
            assert!(!encoded.contains('/'), "must not emit '/'");
            let decoded = b64_url_safe_no_pad_decode(&encoded).expect("decode valid base64url");
            assert_eq!(decoded, data);
        }
        let high_encoded = b64_url_safe_no_pad_encode(&[0xfb, 0xff, 0xfe]);
        assert!(high_encoded.contains('-') || high_encoded.contains('_'));
        assert!(b64_url_safe_no_pad_decode("YWJj=").is_err());
        assert!(b64_url_safe_no_pad_decode("ab+c").is_err());
        assert!(b64_url_safe_no_pad_decode("ab/c").is_err());
        assert!(b64_url_safe_no_pad_decode("a").is_err());
    }

    #[test]
    fn scan_cursor_wire_format_prefixes_fallback_and_enforces_16kib_bound() {
        let opts_with_fb = ListPathOptions {
            bucket: "synology".to_owned(),
            prefix: "p/".to_owned(),
            separator: Some("/".to_owned()),
            ..Default::default()
        };
        let wire =
            encode_listing_scan_marker(&opts_with_fb, "p/C/@dm/00399", &[], &["p/A/".to_owned()])
                .expect("encode scan cursor");
        assert!(
            wire.starts_with("p/A/[rustfs_cache:v2,scan:1,payload:"),
            "wire cursor must prefix fallback before scan tag: {wire}"
        );
        assert!(!wire.contains('='));
        // Stripping or tampering the outer fallback prefix before `[rustfs_cache:` must fail closed.
        let stripped_outer_fb = &wire["p/A/".len()..];
        assert!(!marker_resumes_scan(
            "synology",
            "p/",
            Some("/"),
            stripped_outer_fb
        ));

        let opts_no_fb = ListPathOptions {
            bucket: "synology".to_owned(),
            prefix: "p/".to_owned(),
            separator: Some("/".to_owned()),
            ..Default::default()
        };
        let wire_none =
            encode_listing_scan_marker(&opts_no_fb, "p/C/@dm/00399", &[], &[]).expect("no fb");
        assert!(wire_none.starts_with("[rustfs_cache:v2,scan:1,payload:"));
        let (_, decoded_none) = decode_scan_cursor_wire(&wire_none).expect("decode");
        assert_eq!(decoded_none.fallback, None);
        assert_eq!(decoded_none.pending_prefix.as_deref(), Some("p/C/"));

        let huge = format!(
            "p/A/[rustfs_cache:v2,scan:1,payload:{}]",
            "A".repeat(MAX_SCAN_MARKER_BYTES)
        );
        assert!(huge.len() > MAX_SCAN_MARKER_BYTES);
        assert!(!marker_resumes_scan("synology", "p/", Some("/"), &huge));
    }

    #[test]
    fn issue_10053_fixed_resumption_terminates_with_exact_wire_format_and_bounded_markers() {
        let bucket = build_issue_10053_bucket(2_000);
        let summary = paginate_fixed(&bucket, "p/", Some("/"), 2, 400).expect("paginate");
        assert!(summary.terminated);
        assert_eq!(summary.common_prefixes, vec!["p/A/", "p/C/", "p/G/"]);
        assert!(summary.contents.is_empty());
        assert!(summary.scan_cursor_pages >= 4);
        assert!(summary.cursors_strictly_advanced);
        assert!(summary.no_rewrap_nesting);
        assert!(summary.wire_format_exact);
        assert!(summary.max_marker_len <= MAX_FIXED_MARKER_BYTES);
    }

    #[test]
    fn v1_passthrough_disabled_on_same_state_machine_reproduces_exact_10053_rewrap_bug() {
        let bucket = build_issue_10053_bucket(2_000);
        let buggy = run_v1_passthrough_disabled_negative_control(&bucket, 2, 400, 7)
            .expect("v1_passthrough_enabled=false");
        assert!(!buggy.terminated);
        assert_eq!(buggy.unescaped_scan_tag_counts, vec![1, 2, 3, 4, 5, 6, 7]);
        assert!(buggy.all_layers_stuck_at_same_after_and_prefix);
        assert!(buggy.each_layer_rewraps_previous_cursor_in_fallback);
        assert!(
            buggy.exponential_growth,
            "expected exponential marker growth, got {:?}",
            buggy.marker_lengths
        );
        assert!(*buggy.marker_lengths.last().unwrap() > MAX_SCAN_MARKER_BYTES);
    }

    #[test]
    fn literal_escaping_and_10256_scope_validation_route_tampered_and_cross_scope_markers_literally()
     {
        assert_eq!(
            escape_list_marker("lit/02[rustfs_cache:v1,return:]"),
            "lit/02[rustfs_cache:v1,return:][rustfs_cache:v2,return:]"
        );
        assert_eq!(
            escape_list_marker("lit/03[rustfs_cache:v2,id:x]suffix"),
            "lit/03[rustfs_cache:v2,id:x]suffix[rustfs_cache:v2,return:]"
        );
        assert_eq!(
            escape_list_marker("[rustfs_cache:v2,alpha"),
            "[rustfs_cache:v2,alpha"
        );

        let escaped_v1_lit = "lit/02[rustfs_cache:v1,return:][rustfs_cache:v2,return:]";
        let escaped_scan_lit =
            "lit/04[rustfs_cache:v2,scan:1,payload:literal][rustfs_cache:v2,return:]";
        let info = ListObjectsV2Info {
            is_truncated: true,
            ..Default::default()
        };
        assert_eq!(
            list_objects_next_marker(&info, Some(escaped_v1_lit)).as_deref(),
            Some("lit/02[rustfs_cache:v1,return:]")
        );
        assert_eq!(
            list_objects_next_marker(&info, Some(escaped_scan_lit)).as_deref(),
            Some(escaped_scan_lit)
        );

        let bucket = build_issue_10053_bucket(100);
        let summary = paginate_fixed(&bucket, "p/", Some("/"), 2, 30).expect("cursor source");
        let valid_cursor = summary.first_wire_scan_cursor.expect("scan cursor");
        assert!(marker_resumes_scan(
            "synology",
            "p/",
            Some("/"),
            &valid_cursor
        ));
        assert!(!marker_resumes_scan(
            "other-bucket",
            "p/",
            Some("/"),
            &valid_cursor
        ));
        assert!(!marker_resumes_scan(
            "synology",
            "other/",
            Some("/"),
            &valid_cursor
        ));
        assert!(!marker_resumes_scan("synology", "p/", None, &valid_cursor));
        assert!(!marker_resumes_scan(
            "synology",
            "p/",
            Some("-"),
            &valid_cursor
        ));

        let tampered = "p/A/[rustfs_cache:v2,scan:1,payload:not-valid-base64!!!]";
        let resumed = paginate_v1_with_config(
            &bucket,
            "p/",
            Some("/"),
            Some(tampered),
            5,
            30,
            ListingEngineConfig::default(),
        )
        .expect("tampered V1 marker must resume literally");
        assert!(resumed.terminated);
        assert_eq!(resumed.common_prefixes, vec!["p/C/", "p/G/"]);

        // Negative control (`v1_scope_check_enabled: false`): without #10256 scope check,
        // tampered or cross-scope scan-shaped V1 markers erroneously fail with Err.
        assert!(
            paginate_v1_with_config(
                &bucket,
                "p/",
                Some("/"),
                Some(tampered),
                5,
                30,
                ListingEngineConfig {
                    v1_scope_check_enabled: false,
                    ..ListingEngineConfig::default()
                },
            )
            .is_err()
        );
    }

    #[test]
    fn cache_shaped_prefix_followed_by_2000_delete_markers_has_no_false_positive() {
        let mut bucket = VersionedBucket::new("cache-prefix");
        bucket.put_object("[rustfs_cache:v2,dir/leaf");
        for idx in 0..2_000usize {
            bucket.delete_object(format!("[rustfs_cache:v2,dm/{idx:05}"));
        }
        bucket.put_object("[rustfs_cache:v2,dm/live");
        bucket.put_object("z/tail");

        let summary = paginate_fixed(&bucket, "", Some("/"), 2, 400).expect("paginate");
        assert!(summary.terminated);
        assert_eq!(
            summary.common_prefixes,
            vec!["[rustfs_cache:v2,dir/", "[rustfs_cache:v2,dm/", "z/"]
        );
        assert!(summary.no_rewrap_nesting);
        assert!(summary.wire_format_exact);
        let first_cursor = summary.first_wire_scan_cursor.expect("wire cursor");
        assert_eq!(
            first_cursor.matches("[rustfs_cache:v2,").count(),
            2,
            "wire cursor legitimately contains [rustfs_cache:v2, in both fallback and scan tag"
        );
        assert_eq!(count_unescaped_scan_tags(&first_cursor), 1);
    }

    #[test]
    fn pending_prefix_preserves_dir_entry_and_clears_once_fallback_reaches_prefix() {
        let mut bucket = VersionedBucket::new("boundary");
        bucket.put_object("p/A/x");
        for idx in 0..500usize {
            bucket.delete_object(format!("p/C/@dm/{idx:05}"));
        }
        bucket.put_object("p/C/live1");
        for idx in 0..500usize {
            bucket.delete_object(format!("p/C/z_dm/{idx:05}"));
        }
        bucket.put_object("p/G/y");

        let fixed = paginate_fixed(&bucket, "p/", Some("/"), 1, 400).expect("fixed");
        assert!(fixed.terminated);
        assert_eq!(fixed.common_prefixes, vec!["p/A/", "p/C/", "p/G/"]);
        assert!(fixed.observed_scan_cursors.iter().any(|c| {
            c.fallback.as_deref() == Some("p/A/") && c.pending_prefix.as_deref() == Some("p/C/")
        }));
        assert!(fixed.observed_scan_cursors.iter().any(|c| {
            c.after.starts_with("p/C/")
                && c.fallback.as_deref() == Some("p/C/")
                && c.pending_prefix.is_none()
        }));

        // Forging `pending_prefix: Some("p/C/")` when `fallback >= "p/C/"` must fail closed.
        let forged_stale_pending = encode_scan_cursor(&ScanCursorPayload {
            version: 1,
            bucket: "boundary".to_owned(),
            prefix: "p/".to_owned(),
            delimiter: "/".to_owned(),
            after: "p/C/z_dm/00299".to_owned(),
            pending_prefix: Some("p/C/".to_owned()),
            fallback: Some("p/C/".to_owned()),
        });
        assert!(!marker_resumes_scan(
            "boundary",
            "p/",
            Some("/"),
            &forged_stale_pending
        ));

        let dropped = paginate_v1_with_config(
            &bucket,
            "p/",
            Some("/"),
            None,
            1,
            400,
            ListingEngineConfig {
                preserve_pending_prefix: false,
                ..ListingEngineConfig::default()
            },
        )
        .expect("mutant without pending_prefix preservation");
        assert!(dropped.terminated);
        assert_eq!(
            dropped.common_prefixes,
            vec!["p/A/", "p/G/"],
            "ignoring pending_prefix must prune DirEntry(p/C/) and drop p/C/"
        );
    }

    #[tokio::test]
    async fn live_sim_cluster_degraded_listing_passes_with_distinct_hashes_across_topologies() {
        let mut hashes = std::collections::BTreeSet::new();
        for kind in [
            TopologyKind::OneByOne,
            TopologyKind::OneByFour,
            TopologyKind::ThreeByOne,
            TopologyKind::ThreeByTwo,
            TopologyKind::FourByTwo,
            TopologyKind::FourByFour,
        ] {
            let probes = ProbeRegistry::new();
            let mut oracle = ConsistencyOracle::new(probes);
            let outcome = exercise_live_sim_cluster_listing(kind.spec(), 10_053, &mut oracle).await;
            assert!(outcome.ok, "topology {kind} failed SimCluster listing");
            assert!(
                oracle.violations().is_empty(),
                "topology {kind} oracle violations: {:?}",
                oracle.violations()
            );
            hashes.insert(outcome.durable_hash);
        }
        assert_eq!(
            hashes.len(),
            6,
            "all 6 topologies must produce distinct durable state hashes"
        );
    }
}
