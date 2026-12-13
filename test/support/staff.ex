defmodule McpGatehouse.Test.Staff do
  @moduledoc "The host's own staff: owners outside every tenant, the way a tenantless server loads them."

  defstruct [:id, :email]

  @type t :: %__MODULE__{id: String.t(), email: String.t()}

  @doc "A fresh member of staff."
  @spec new() :: t()
  def new, do: %__MODULE__{id: Ash.UUID.generate(), email: "staff@example.test"}

  @doc "Loads staff the way `c:McpGatehouse.Server.load_user/2` would: only for a grant without a company."
  @spec load(String.t(), String.t() | nil) :: {:ok, t()} | :error
  def load(id, nil), do: {:ok, %__MODULE__{id: id, email: "staff@example.test"}}
  def load(_id, _company_id), do: :error
end
