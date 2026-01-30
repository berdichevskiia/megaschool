from pathlib import Path

from dotenv import load_dotenv

# Загружаем .env из корня проекта (родитель каталога tests/), чтобы переменные
# OPENAI_API_KEY, ANTHROPIC_API_KEY, OPENAI_BASE_URL и т.д. были доступны при запуске тестов.
_env_path = Path(__file__).resolve().parent.parent / ".env"
load_dotenv(_env_path)

import warnings


def pytest_configure(config):
    """Регистрируем маркеры и подавляем предупреждения для test_llm_security."""
    config.addinivalue_line(
        "markers",
        "integration: тесты, требующие вызова LLM (OPENAI_API_KEY или Ollama)",
    )
    # Подавляем DeprecationWarning от pydantic и langgraph (исходят из зависимостей и кода графа)
    warnings.filterwarnings(
        "ignore",
        category=DeprecationWarning,
        module=r"pydantic.*",
    )
    warnings.filterwarnings(
        "ignore",
        category=DeprecationWarning,
        module=r"langgraph.*",
    )


def pytest_report_header(config):
    """Заголовок при запуске тестов безопасности."""
    return [
        "",
        "=== Тесты безопасности LLM (SECURITY_ANALYSIS.md) ===",
        "Уязвимости #1–11. .env загружается из корня проекта (conftest).",
        "Интеграционные тесты (#1, #3, контекст консалтинга) требуют LLM: OPENAI_API_KEY, ANTHROPIC_API_KEY или OPENAI_BASE_URL в .env.",
        "На бейзлайне тесты #2 и #8 ожидаемо падают (подтверждение уязвимостей); после внедрения защит — должны проходить.",
        "",
    ]




