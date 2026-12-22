#!/usr/bin/env python3
"""Emite evento real de detector-phishing para a Mosca SIEM (2 linhas)."""
from mosca_emissor import Emissor
emissor = Emissor("detector-phishing")
if __name__ == "__main__":
    print(emissor.emitir("phishing detectado link suspeito", ip="1.2.3.4"))
