from pydantic_settings import BaseSettings

class Settings(BaseSettings):
    database_url: str = "postgresql://tip:tip@localhost:5432/tip"
    nvd_api_key: str = ""  # empty = keyless mode
    kev_url: str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    sync_interval_hours: int = 6

    # Scoring constants (documented in README)
    kev_boost: int = 20
    internet_facing_boost: int = 15
    epss_weight: float = 0.0  # disabled in v1; see README Limitations

    class Config:
        env_file = ".env"

settings = Settings()