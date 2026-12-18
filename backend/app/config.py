from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict


BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
SANDBOX_DIR = BASE_DIR / "sandbox_workspace"
DATA_DIR.mkdir(parents=True, exist_ok=True)
SANDBOX_DIR.mkdir(parents=True, exist_ok=True)


class Settings(BaseSettings):
    app_name: str = "MCP HITL Security Gateway"
    secret_key: str = "mcp-hitl-dev-signing-secret-change-in-prod"
    database_url: str = f"sqlite:///{(DATA_DIR / 'gateway.db').as_posix()}"
    target_db_path: Path = DATA_DIR / "target_app.db"
    sandbox_root: Path = SANDBOX_DIR
    approval_ttl_seconds: int = 300
    demo_reviewer_username: str = "security-lead"
    demo_reviewer_password: str = "hitl-approve-2026"
    github_token: str = ""
    ollama_base_url: str = "http://localhost:11434"
    ollama_model: str = "llama3.1:8b"
    cors_origins: list[str] = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:3000",
    ]

    model_config = SettingsConfigDict(env_file=".env", env_prefix="MCP_HITL_", extra="ignore")


settings = Settings()
