import Lake
open Lake DSL

package gateway where
  moreLinkArgs := #["-lLake", "-lsodium", "-lcurl"]

require weblib from git "https://github.com/langify-org/weblib.git" @ "56ec5c8d71d43a81af54e28ede3118b47c7ff93f"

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
