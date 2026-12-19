from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_env: str = "dev"
    database_url: str = "sqlite:///./aegisops.db"
    groq_api_key: str = ""
    gemini_api_key: str = ""
    default_provider: str = "groq"
    max_retries: int = 2

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")


settings = Settings()
