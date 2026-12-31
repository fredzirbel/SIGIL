# Test the queries in a real Sentinel workspace

`main.bicep` creates a small [Microsoft Sentinel](https://learn.microsoft.com/azure/sentinel/quickstart-onboard) workspace. `check.py` sends the attacks from `sample_logs/` to it, runs the query of every rule, and says which attacks were found. Before it sends anything, it makes the same checks as `sigil test`: it stops if a rule is missing, invalid or has no sample log.

**Cost:** a new workspace is [free for 31 days, up to 10 GB a day](https://learn.microsoft.com/azure/sentinel/billing). This one stops at 0.1 GB a day, and a run sends a few KB. Delete the resource group before the 31 days are over.

**You need** an Azure subscription where you are Owner, the [Azure CLI](https://learn.microsoft.com/cli/azure/install-azure-cli), and SIGIL installed (`pip install -e .`).

```bash
az login
az provider register --namespace Microsoft.OperationsManagement --wait
az group create --name sigil-lab --location eastus
az deployment group create --resource-group sigil-lab --template-file sentinel-lab/main.bicep \
  --parameters userId=$(az ad signed-in-user show --query id --output tsv)

python sentinel-lab/check.py --resource-group sigil-lab

# At the end: deletes the workspace and everything in it
az group delete --name sigil-lab
```

**If the deployment stops with `InvalidOutputTable`,** Sentinel is still creating its tables. Wait two minutes and run the same `az deployment` command again. After it, wait five minutes before `check.py`: the right to send logs needs that long.

**`NOT CHECKED`** means that the lab has no table for this kind of event. It has tables for process, registry value, network and AWS events. Such a rule does not count as working.

**What it proves:**

- Windows process events are sent as raw event 4688. Sentinel's own functions have to translate them, as with a real computer.
- AWS events are sent in the format of Sentinel's `AWSCloudTrail` table.
- Linux process, registry and network events are sent in the format that the queries expect. For these, the test covers the query, not the translation of real logs.
