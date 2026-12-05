// SPDX-License-Identifier: MPL-2.0
package protocol

import "testing"

func TestBackupGuardFixedSlotLimits(t *testing.T) {
 good := FileInfo{Name:"slot.bin", Type:FileInfoTypeFile, Size:1<<20,
  Blocks:[]BlockInfo{{Offset:0,Size:1<<20,Hash:make([]byte,32)}}}
 if err:=checkBackupGuardIndex("pair-test-incoming",[]FileInfo{good});err!=nil { t.Fatal(err) }
 tests:=[]FileInfo{good,good,good,good,good,good}
 tests[0].Size++
 tests[1].Name="other.bin"
 tests[2].Type=FileInfoTypeSymlink
 tests[3].Blocks=[]BlockInfo{{Offset:0,Size:2<<20,Hash:make([]byte,32)}}
 tests[4].Blocks=[]BlockInfo{{Offset:1,Size:1<<20,Hash:make([]byte,32)}}
 tests[5].Version=Vector{Counters:make([]Counter,3)}
 for i,file:=range tests {
  if checkBackupGuardIndex("pair-test-incoming",[]FileInfo{file})==nil { t.Fatalf("accepted invalid case %d",i) }
 }
 if checkBackupGuardIndex("pair-test-incoming",[]FileInfo{good,good})==nil {t.Fatal("duplicate slot accepted")}
 if checkBackupGuardIndex("pair-test-request",[]FileInfo{good})==nil {t.Fatal("payload in control stream")}
 if checkBackupGuardIndex("arbitrary",nil)==nil {t.Fatal("unrecognized folder accepted")}
 if MaxMessageLen!=2<<20 || MaxRequestSize!=1<<20 {t.Fatal("wire allocation limits changed")}
}
