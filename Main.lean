import Gateway.Serve

private def usage := "mcp-gateway check [--offline] --config FILE\nmcp-gateway serve --config FILE"

def main (args : List String) : IO UInt32 := do
  try
    if args == ["--help"] || args == ["-h"] then IO.println usage; return 0
    let action :: rest := args | throw (IO.userError usage)
    let offline := rest.contains "--offline"
    let filename ← match rest.erase "--offline" with
      | ["--config",path] | ["-c",path] => pure path
      | [] => do pure ((← IO.getEnv "MCP_GATEWAY_CONFIG").getD "")
      | _ => throw (IO.userError usage)
    unless (action == "check" || (action == "serve" && !offline)) && !filename.isEmpty do throw (IO.userError usage)
    Gateway.Transport.initializeRuntime
    let config ← Gateway.Config.read filename
    if action == "serve" then
      Gateway.Web.serve (← Gateway.load config true)
      return 0
    unless offline do discard <| Gateway.load config false
    IO.println s!"ok ({if offline then "offline" else "online"}): {config.credentials.length} credentials, {config.upstreams.length} upstreams, {config.clients.length} clients, {config.endpoints.length} endpoints"
    return 0
  catch e =>
    IO.eprintln (toString e)
    return 1
