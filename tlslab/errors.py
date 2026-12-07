"""Exit codes and the errors that map to them."""

EXIT_OK = 0  # success, or no findings at or above the threshold
EXIT_FAILED = 1  # checks failed or findings found
EXIT_RUNTIME = 2  # runtime error: unreachable, docker missing, not implemented
EXIT_BAD_INPUT = 3  # bad input file


class TlslabError(Exception):
    """An error the CLI reports in one line and turns into an exit code."""

    exit_code = EXIT_RUNTIME


class BadInputError(TlslabError):
    """An input file is missing, unreadable or invalid."""

    exit_code = EXIT_BAD_INPUT
