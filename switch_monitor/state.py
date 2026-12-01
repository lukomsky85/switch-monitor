"""Разделяемые примитивы синхронизации без доменной логики."""
import threading

MONITOR_WAKE = threading.Event()
