import Lake
open Lake DSL

package gateway where
  moreLinkArgs := #["-lLake", "-lsodium", "-lcurl"]

require jsonrpc from git "https://github.com/langify-org/jsonrpc.git" @ "a611751f8384b7497469e3a23697445174fc0581"

lean_lib Weblib
lean_lib Gateway

input_file native where path := "native.c"
target adapter pkg : System.FilePath := do
  let src ← native.fetch
  buildO (pkg.buildDir / "native.o") src #["-I", (← getLeanIncludeDir).toString]
    #["-std=gnu11", "-Wall", "-O2", "-fPIC"]

extern_lib libadapter pkg := do
  buildStaticLib (pkg.staticLibDir / nameToStaticLib "adapter") #[← adapter.fetch]

@[default_target] lean_exe «mcp-gateway» where
  root := `Main
