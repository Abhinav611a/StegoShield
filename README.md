# StegoShield: Multi-Format Encrypted Steganography Tool

StegoShield is a Python-based steganography project for hiding and extracting encrypted messages across images, audio, video, text files, and network packets.

## Features

- Supports image, audio, video, text, and network steganography workflows.
- Provides both a command-line interface and a PyQt6 desktop GUI.
- Encrypts messages with AES-EAX and PBKDF2-derived keys before embedding.
- Uses LSB-based hiding for image, audio, and video media.
- Includes zero-width Unicode text hiding and IP packet ID covert-channel messaging.

## Tech Stack

Python, PyQt6, OpenCV, PyCryptodome, Scapy, MoviePy, PyDub, Wave

## Run

```powershell
python main.py --help
python gui_steganography.py
```
