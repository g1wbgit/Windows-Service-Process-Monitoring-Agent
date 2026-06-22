# Windows-Service-Process-Monitoring-Agent

r"""
Simple Windows Service & Process Monitoring Agent

Workflow:
start -> enumerate processes & services -> analyze process tree -> audit startup
services -> detect anomalous processes -> generate alerts -> export text report

Run from Administrator PowerShell for best results:
    python .\windows_monitor_agent.py

Install requirements:
    python -m pip install psutil wmi pywin32
"""
