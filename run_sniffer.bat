@echo off
title Real-Time Network Packet Sniffer
cd /d "%~dp0"
echo.
echo Starting Packet Sniffer (capturing 20 packets)...
echo.
"C:\Users\lenovo\AppData\Local\Programs\Python\Python314\python.exe" packet_sniffer.py --count 20
echo.
echo ================================================
echo   Capture complete! Review the output above.
echo ================================================
echo.
pause
