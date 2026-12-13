defmodule McpGatehouse.MountPathTest do
  @moduledoc """
  A second MCP on the same host, mounted at its own path and for owners outside
  every tenant: it is discovered at the path-suffixed well-known locations (RFC
  9728, RFC 8414), its OAuth endpoints and issuer carry its path, and a grant
  without a company runs the whole flow. The default server's URLs do not move.
  """
  use ExUnit.Case, async: true

  alias McpGatehouse.OAuth.Authorization
  alias McpGatehouse.OAuth.ServerActor
  alias McpGatehouse.Test.Flow
  alias McpGatehouse.Test.Staff
  alias McpGatehouse.Test.StaffAccessToken
  alias McpGatehouse.Test.StaffServer
  alias McpGatehouse.Test.User

  @host "https://mcp.example.test"

  test "the staff server is discovered at its own path, with its own issuer and endpoints" do
    resource = "/.well-known/oauth-protected-resource/admin/mcp" |> Flow.get() |> Flow.json()

    assert resource["resource"] == @host <> "/admin/mcp"
    assert resource["authorization_servers"] == [@host <> "/admin/mcp"]

    server = "/.well-known/oauth-authorization-server/admin/mcp" |> Flow.get() |> Flow.json()

    assert server["issuer"] == @host <> "/admin/mcp"
    assert server["authorization_endpoint"] == @host <> "/admin/mcp/oauth/authorize"
    assert server["token_endpoint"] == @host <> "/admin/mcp/oauth/token"
    assert server["registration_endpoint"] == @host <> "/admin/mcp/oauth/register"
    assert server["revocation_endpoint"] == @host <> "/admin/mcp/oauth/revoke"
  end

  test "the default server keeps its bare well-known locations and endpoint-only issuer" do
    resource = "/.well-known/oauth-protected-resource" |> Flow.get() |> Flow.json()
    server = "/.well-known/oauth-authorization-server" |> Flow.get() |> Flow.json()

    assert resource["resource"] == @host <> "/mcp"
    assert server["issuer"] == @host
    assert server["token_endpoint"] == @host <> "/mcp/oauth/token"
  end

  test "an unauthenticated call names the staff server's own metadata in its challenge" do
    conn =
      Flow.post_json("/admin/mcp", %{"jsonrpc" => "2.0", "id" => 1, "method" => "tools/list"})

    assert conn.status == 401

    assert Plug.Conn.get_resp_header(conn, "www-authenticate") == [
             ~s(Bearer resource_metadata="#{@host}/.well-known/oauth-protected-resource/admin/mcp")
           ]
  end

  test "an owner without a company registers, consents, exchanges, calls, refreshes and revokes" do
    staff = Staff.new()

    %{"client_id" => client_id} =
      "/admin/mcp/oauth/register"
      |> Flow.post_json(%{"client_name" => "Claude", "redirect_uris" => [Flow.redirect_uri()]})
      |> Flow.json()

    {verifier, challenge} = Flow.pkce()

    {:ok, authorization} =
      Authorization.validate(StaffServer, Flow.authorize_params(client_id, challenge))

    {:ok, callback} = Authorization.approve(StaffServer, authorization, staff)

    %{"code" => code, "iss" => issuer} = Flow.query(callback)
    assert issuer == @host <> "/admin/mcp"

    tokens =
      client_id
      |> exchange("authorization_code", %{"code" => code, "code_verifier" => verifier})
      |> Flow.json()

    {:ok, row} = StaffAccessToken.get_by_token(tokens["access_token"], actor: ServerActor.new())
    assert row.user_id == staff.id
    assert row.company_id == nil

    assert Flow.rpc_through(StaffServer, "tools/list", %{}, tokens["access_token"]).status == 200

    refreshed =
      client_id
      |> exchange("refresh_token", %{"refresh_token" => tokens["refresh_token"]})
      |> Flow.json()

    assert Flow.rpc_through(StaffServer, "tools/list", %{}, refreshed["access_token"]).status ==
             200

    assert Flow.rpc_through(StaffServer, "tools/list", %{}, tokens["access_token"]).status == 401

    revoked =
      Flow.post_form("/admin/mcp/oauth/revoke", %{
        "token" => refreshed["access_token"],
        "client_id" => client_id
      })

    assert revoked.status == 200

    assert Flow.rpc_through(StaffServer, "tools/list", %{}, refreshed["access_token"]).status ==
             401
  end

  test "a tenant user cannot consent on the staff server" do
    %{"client_id" => client_id} =
      "/admin/mcp/oauth/register"
      |> Flow.post_json(%{"client_name" => "Claude", "redirect_uris" => [Flow.redirect_uri()]})
      |> Flow.json()

    {_verifier, challenge} = Flow.pkce()

    {:ok, authorization} =
      Authorization.validate(StaffServer, Flow.authorize_params(client_id, challenge))

    {:ok, callback} = Authorization.approve(StaffServer, authorization, User.admin())

    assert %{"error" => "access_denied"} = Flow.query(callback)
    refute Map.has_key?(Flow.query(callback), "code")
  end

  test "a grant without a company finds its own live tokens and no tenant's" do
    staff = Staff.new()
    minted = for _token <- 1..2, do: mint(staff.id, nil)
    _tenant_token = mint(staff.id, Ash.UUID.generate())

    {:ok, live} =
      StaffAccessToken.live_in_grant("staff-client", staff.id, nil, actor: ServerActor.new())

    assert live |> Enum.map(& &1.id) |> Enum.sort() == minted |> Enum.map(& &1.id) |> Enum.sort()
  end

  defp exchange(client_id, grant_type, params) do
    Flow.post_form(
      "/admin/mcp/oauth/token",
      Map.merge(
        %{
          "grant_type" => grant_type,
          "client_id" => client_id,
          "redirect_uri" => Flow.redirect_uri()
        },
        params
      )
    )
  end

  defp mint(user_id, company_id) do
    {:ok, minted} =
      StaffAccessToken.mint(
        %{
          client_id: "staff-client",
          user_id: user_id,
          company_id: company_id,
          scopes: ["mcp:read"]
        },
        actor: ServerActor.new()
      )

    minted
  end
end
