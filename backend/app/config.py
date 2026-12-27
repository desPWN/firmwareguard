from functools import lru_cache
from pathlib import Path

from pydantic import AliasChoices, Field
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(PROJECT_ROOT / ".env"), env_file_encoding="utf-8",
        extra="ignore",
    )

    database_url: str = "postgresql+asyncpg://firmwareguard:firmwareguard@localhost:5432/firmwareguard"
    storage_root: str = "/data/firmware"
    max_upload_size_mb: int = 500
    max_tool_output_kb: int = 30
    ghidra_path: str = Field(
        default="/opt/ghidra",
        validation_alias=AliasChoices("GHIDRA_PATH", "GHIDRA_INSTALL_DIR"),
    )
    ghidra_scripts_path: str = "/opt/ghidra_scripts"
    ghidra_timeout: int = 300
    nvd_api_key: str = ""
    emulation_timeout_minutes: int = 30
    emulation_max_sessions: int = 3
    emulation_memory_limit_mb: int = 1024
    emulation_cpu_limit: float = 1.0
    emulation_image: str = "firmwareguard-emulation"
    emulation_kernel_dir: str = "/opt/kernels"
    emulation_network: str = "firmwareguard_emulation_net"
    fuzzing_image: str = "firmwareguard-fuzzing"
    fuzzing_timeout_minutes: int = 120
    fuzzing_max_campaigns: int = 1
    fuzzing_memory_limit_mb: int = 2048
    fuzzing_cpu_limit: float = 2.0
    fuzzing_data_dir: str = "/data/fuzzing"
    uart_bridge_host: str = "host.docker.internal"
    uart_bridge_port: int = 9999
    uart_bridge_token: str = ""
    uart_command_timeout: int = 30
    flash_bridge_host: str = "host.docker.internal"
    flash_bridge_port: int = 9998
    flash_bridge_token: str = ""
    flash_bridge_allowed_hosts: str = ""
    cors_origins: str = (
        "http://localhost:3000,http://127.0.0.1:3000,"
        "http://localhost:5173,http://127.0.0.1:5173"
    )
    cors_origin_regex: str = (
        r"^https?://("
        r"localhost|127\.0\.0\.1|"
        r"10\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
        r"172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|"
        r"192\.168\.\d{1,3}\.\d{1,3}|"
        r"100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}"
        r")(:\d+)?$"
    )
    auth_password: str = ""
    enable_host_terminal: bool = False
    cleanup_interval_seconds: int = 300
    log_level: str = "INFO"


@lru_cache
def get_settings() -> Settings:
    return Settings()
