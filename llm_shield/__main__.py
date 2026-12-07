"""Package entrypoint enabling `python -m llm_shield ...`."""

import sys

from llm_shield.cli import main

if __name__ == "__main__":
    sys.exit(main())
