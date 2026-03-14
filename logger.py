import logging
from pathlib import Path


def setup_logger(log_file: str = "report.txt") -> logging.Logger:
    """
    Configure and return a logger that writes clean scan output to report.txt
    """
    Path(log_file).touch(exist_ok=True)

    logger = logging.getLogger("sql_injection_scanner")
    logger.setLevel(logging.INFO)

    # Prevent duplicate handlers if imported multiple times
    if logger.handlers:
        return logger

    formatter = logging.Formatter(
        "%(asctime)s | %(levelname)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    file_handler = logging.FileHandler(log_file, encoding="utf-8")
    file_handler.setLevel(logging.INFO)
    file_handler.setFormatter(formatter)

    logger.addHandler(file_handler)
    return logger