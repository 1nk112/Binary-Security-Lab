"""ELFScope: a small, dependency-free ELF inspection tool for the lab.

The package deliberately uses only the Python standard library so that it can
run on both Windows and Linux.  It is a teaching/research aid rather than a
replacement for readelf, objdump, checksec, pwntools, or a full ELF loader.
"""

__version__ = "0.1.0"

__all__ = ["__version__"]
