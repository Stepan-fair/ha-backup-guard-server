// Copyright (C) 2026 Backup Guard contributors.
// SPDX-License-Identifier: MPL-2.0
// Backup Guard modification: reject unbounded indexes BEFORE model/database IO.
package protocol

import (
 "errors"
 "strings"
 "google.golang.org/protobuf/proto"
)

var errBackupGuardIndex = errors.New("index exceeds Backup Guard fixed-slot contract")

func checkBackupGuardIndex(folder string, files []FileInfo) error {
 allowed := map[string]int64{}
 switch {
 case strings.HasSuffix(folder, "-incoming"):
  allowed["slot.bin"] = 1 << 20
  allowed["slot.json"] = 64 << 10
 case strings.HasSuffix(folder, "-request"):
  allowed["job.json"] = 64 << 10
  allowed["lease.json"] = 64 << 10
 case strings.HasSuffix(folder, "-ack"):
  allowed["job.json"] = 64 << 10
  allowed["lease.json"] = 64 << 10
  allowed["chunk.json"] = 64 << 10
 default:
  return errBackupGuardIndex
 }
 if len(files) > len(allowed) { return errBackupGuardIndex }
 seen := make(map[string]bool, len(files))
 for _, file := range files {
  limit, ok := allowed[file.Name]
  if !ok || seen[file.Name] || file.Type != FileInfoTypeFile || file.Size < 0 || file.Size > limit ||
   len(file.Version.Counters) > 2 || len(file.Blocks) > 8 || len(file.SymlinkTarget) != 0 ||
   len(file.Encrypted) != 0 || len(file.BlocksHash) > 32 || len(file.PreviousBlocksHash) > 32 ||
   proto.Size(file.Platform.toWire()) > 1024 || file.RawBlockSize < 0 || file.RawBlockSize > 1<<20 ||
   file.Platform.Linux != nil || file.Platform.Darwin != nil || file.Platform.FreeBSD != nil || file.Platform.NetBSD != nil {
   return errBackupGuardIndex
  }
  seen[file.Name] = true
  if file.Deleted || file.IsInvalid() {
   if len(file.Blocks) != 0 { return errBackupGuardIndex }
   continue
  }
  var offset int64
  for _, block := range file.Blocks {
   if block.Offset != offset || block.Size < 0 || block.Size > 1<<20 || len(block.Hash) != 32 {
    return errBackupGuardIndex
   }
   offset += int64(block.Size)
   if offset > limit { return errBackupGuardIndex }
  }
  if offset != file.Size { return errBackupGuardIndex }
 }
 return nil
}
