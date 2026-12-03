"""Подключает guards, фильтры представления и веб-маршруты."""
from . import security, cluster, presentation, audit  # noqa: F401
from . import routes  # noqa: F401
