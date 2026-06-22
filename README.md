# Windows-Service-Process-Monitoring-Agent

An agent/Application used to detect various process anomalies, weak and exploitable files & suspicoius parent-child file system used in malware execution

Workflow of the Agent:
start -> enumerate processes & services -> analyze process tree -> audit startup
services -> detect anomalous processes -> generate alerts -> export text report

# Below is the instructions to initialize and execute the agent:

1. Setup up the source code in a folder where a report can be generated later in the same folder

2. Installtion requirements:
    py -m pip install psutil wmi pywin32

3. Run from Administrator PowerShell for best results (any IDE supporting python also recommended):
    py .\windows_monitor_agent.py

4. The report will be generated in the folder as:
        report\detection-report-[Hostname]-[Date]-[Timestamp].txt
   
6. To view report in IDE or powershell, enter:
   start report\detection-report-[Hostname]-[Date]-[Timestamp].txt
     



