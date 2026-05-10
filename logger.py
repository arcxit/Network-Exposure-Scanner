import logging
from datetime import datetime

def setup_logger():
    log_filename = f"audit_log_{datetime.now().strftime('%Y%m%d')}.txt"
    logging.basicConfig(
        filename=log_filename,
        level=logging.INFO,
        format='%(asctime)s | %(levelname)s | %(message)s'
    )
    logging.info("Audit Session Started")
    return log_filename

def log(message):
    logging.info(message)
    print(f"[LOG] {message}")