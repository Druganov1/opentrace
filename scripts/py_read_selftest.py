"""Read-client self test used by scripts/adapter_test.ps1."""
from pyotrace import OpenTrace

ot = OpenTrace()
st = ot.status()
assert st["capturing"] is True, st
flows = ot.flows()
assert "total" in flows and "items" in flows
assert isinstance(ot.stats(), dict)
assert isinstance(ot.endpoints(), list)
assert isinstance(ot.rules(), dict)
print("  status ok, flows total =", flows["total"])
print("  stats / endpoints / rules ok")
