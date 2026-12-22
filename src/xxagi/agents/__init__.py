"""Built-in agents. Always available; plugins can never replace them."""
from .analyst import Analyst
from .coder import Coder
from .researcher import Researcher

BUILTIN_AGENTS = (Analyst, Coder, Researcher)
