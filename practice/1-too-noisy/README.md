# 1. Too noisy

## The situation

"Your PowerShell rule woke me up again. I only restarted the print service on a server, and it told me that I was downloading malware. If it does that every day, nobody will read its alerts anymore."

## What to reach

The rule still finds PowerShell commands that download something. It stays quiet when an admin does normal work.

The rule: `rule.yml` in this folder is a copy of [`rules/windows/process_creation/proc_creation_win_powershell_download_cradle.yml`](../../rules/windows/process_creation/proc_creation_win_powershell_download_cradle.yml).

Test it on the logs that you can see:

```
sigil test practice/1-too-noisy -l practice/1-too-noisy/logs
```

When that passes, test it on the hidden ones:

```
sigil test practice/1-too-noisy -l practice/1-too-noisy/hidden
```

<details>
<summary>A hint, if you are stuck</summary>

Read the command in `harmless_restart_print_service.json` slowly, next to the list in the rule. Which entry of the list makes the rule react, and where in the command is it? The [page about modifiers](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-modifiers.md) shows the ways in which a rule can compare a text.

</details>

## After it passes

Which other entries in the list could cause the same problem one day?

Then do [the last step](../README.md#the-last-step-use-what-you-learned).
