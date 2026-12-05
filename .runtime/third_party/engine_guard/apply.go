// SPDX-License-Identifier: MPL-2.0
// Fixed-source patch installer. Does not download or execute external commands.
package main

import (
 "crypto/sha256"
 "fmt"
 "os"
 "path/filepath"
 "strings"
)

func main() {
 if len(os.Args)!=2 {panic("expected source directory")}
 root:=os.Args[1];path:=filepath.Join(root,"lib/protocol/protocol.go")
 raw,err:=os.ReadFile(path);if err!=nil {panic(err)}
 if fmt.Sprintf("%x",sha256.Sum256(raw))!="68caeef5343628f2d3e0a1691ad3d450df687cd3e05bf1459c745c6cc1fc8069" {panic("unreviewed protocol source")}
 text:=string(raw)
 replacements:=[][2]string{
  {"MaxMessageLen = 500 * 1000 * 1000","MaxMessageLen = 2 << 20 // Backup Guard bounded wire allocation"},
  {"MaxRequestSize = 2 * MaxBlockSize","MaxRequestSize = 1 << 20 // Backup Guard fixed payload slot"},
  {"if err := checkIndexConsistency(idx.Files); err != nil {","if err := checkBackupGuardIndex(idx.Folder, idx.Files); err != nil { return newProtocolError(err, msgContext) }; if err := checkIndexConsistency(idx.Files); err != nil {"},
  {"if err := checkIndexConsistency(idxUp.Files); err != nil {","if err := checkBackupGuardIndex(idxUp.Folder, idxUp.Files); err != nil { return newProtocolError(err, msgContext) }; if err := checkIndexConsistency(idxUp.Files); err != nil {"},
 }
 for _,r:=range replacements {
  if strings.Count(text,r[0])!=1 {panic("unexpected patch target")}
  text=strings.Replace(text,r[0],r[1],1)
 }
 if err=os.WriteFile(path,[]byte(text),0644);err!=nil {panic(err)}
 for _,name:=range []string{"backup_guard.go","backup_guard_test.go"} {
  data,e:=os.ReadFile(filepath.Join("/build/guard",name));if e!=nil {panic(e)}
  if e=os.WriteFile(filepath.Join(root,"lib/protocol",name),data,0644);e!=nil {panic(e)}
 }
}
