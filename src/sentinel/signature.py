"""Authenticode check of a stopped program (Windows only)."""

from __future__ import annotations

import logging
import os
import sys

log = logging.getLogger(__name__)


def is_signed(exe: str | None) -> bool | None:
    """True/False for a valid embedded signature, ``None`` if unknown.

    Offline: no revocation lookup. Windows signs its own binaries through
    catalog files, which this does not search, so an unsigned result below
    the Windows directory is reported as unknown.
    """
    if sys.platform != "win32" or not exe or not os.path.isfile(exe):
        return None
    try:
        signed = _verify(exe)
    except OSError:
        log.exception("signature check failed for %s", exe)
        return None
    windir = os.path.normcase(os.environ.get("SystemRoot", r"C:\Windows")) + os.sep
    if not signed and os.path.normcase(exe).startswith(windir):
        return None
    return signed


if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    class _GUID(ctypes.Structure):
        _fields_ = [("d1", wintypes.DWORD), ("d2", wintypes.WORD), ("d3", wintypes.WORD), ("d4", ctypes.c_ubyte * 8)]

    class _FileInfo(ctypes.Structure):
        _fields_ = [("cbStruct", wintypes.DWORD), ("pcwszFilePath", wintypes.LPCWSTR),
                    ("hFile", wintypes.HANDLE), ("pgKnownSubject", ctypes.c_void_p)]

    class _TrustData(ctypes.Structure):
        _fields_ = [("cbStruct", wintypes.DWORD), ("pPolicyCallbackData", ctypes.c_void_p),
                    ("pSIPClientData", ctypes.c_void_p), ("dwUIChoice", wintypes.DWORD),
                    ("fdwRevocationChecks", wintypes.DWORD), ("dwUnionChoice", wintypes.DWORD),
                    ("pFile", ctypes.POINTER(_FileInfo)), ("dwStateAction", wintypes.DWORD),
                    ("hWVTStateData", wintypes.HANDLE), ("pwszURLReference", wintypes.LPCWSTR),
                    ("dwProvFlags", wintypes.DWORD), ("dwUIContext", wintypes.DWORD),
                    ("pSignatureSettings", ctypes.c_void_p)]

    # WINTRUST_ACTION_GENERIC_VERIFY_V2
    _ACTION = _GUID(0x00AAC56B, 0xCD44, 0x11D0, (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE))
    _UI_NONE, _CHOICE_FILE = 2, 1
    _STATE_VERIFY, _STATE_CLOSE = 1, 2
    _CACHE_ONLY = 0x1000  # WTD_CACHE_ONLY_URL_RETRIEVAL: never touch the network

    def _verify(exe: str) -> bool:
        trust = ctypes.WinDLL("wintrust").WinVerifyTrust
        trust.argtypes = [wintypes.HWND, ctypes.POINTER(_GUID), ctypes.POINTER(_TrustData)]
        trust.restype = wintypes.LONG
        info = _FileInfo(ctypes.sizeof(_FileInfo), exe, None, None)
        data = _TrustData(cbStruct=ctypes.sizeof(_TrustData), dwUIChoice=_UI_NONE, dwUnionChoice=_CHOICE_FILE,
                          pFile=ctypes.pointer(info), dwStateAction=_STATE_VERIFY, dwProvFlags=_CACHE_ONLY)
        try:
            return trust(None, ctypes.byref(_ACTION), ctypes.byref(data)) == 0
        finally:
            data.dwStateAction = _STATE_CLOSE
            trust(None, ctypes.byref(_ACTION), ctypes.byref(data))
