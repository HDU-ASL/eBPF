from pathlib import Path
import shutil
root=Path(__file__).resolve().parents[1]
shutil.copyfile(root/"contracts/event.v1.schema.json",root/"agent/internal/contract/event.v1.schema.json")
print("synced Go embedded schema from contracts/event.v1.schema.json")
