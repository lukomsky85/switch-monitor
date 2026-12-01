"""Подключает guards, фильтры представления и веб-маршруты."""
from . import security, cluster, presentation  # noqa: F401
from . import routes  # noqa: F401
