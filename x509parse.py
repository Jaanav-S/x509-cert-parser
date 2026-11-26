"""ASN.1 DER decoding and X.509 certificate parsing."""

import argparse
import base64
import ipaddress
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
