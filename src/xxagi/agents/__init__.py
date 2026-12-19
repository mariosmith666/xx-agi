"""Built-in agents. Always available; plugins can never replace them."""
from .analyst import Analyst
from .researcher import Researcher

BUILTIN_AGENTS = (Analyst, Researcher)
