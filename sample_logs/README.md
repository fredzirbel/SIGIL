# Sample logs

Each `.json` file holds one or more events, and says which rules should find them. The [main README](../README.md#adding-a-sample-log) explains the format.

Most of the events are made up. The files with `recorded` in their name are real: someone ran an attack technique in a lab, and Sysmon, a free logging tool from Microsoft, wrote down what happened. That is why they have so many fields. A rule needs only a few of them, and finding the right ones is part of the work.

`malicious` in a name means that at least one rule should find the event, and `benign` means that it is harmless. `ignore` means that the event comes from an attack test too, but from one that none of the rules here is made for.

## Where the recorded events come from

They come from the regression data of [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma/tree/a75d8c60219e454740c88a104b2526ad94bb03ba/regression_data), the events that the Sigma project uses to test its own rules. The key `source` in each file links to the original. Thank you to the people who recorded and shared them, as named in the `info.yml` next to each original:

| File | Recorded by |
|------|-------------|
| `practice/5-from-zero/logs/recorded_create_backup.json` | frack113 |
| `windows_cscript_same_computer_recorded_ignore.json` | frack113 |
| `windows_lsass_search_recorded_ignore.json` | SigmaHQ Team |
| `windows_mimikatz_recorded_malicious.json` | frack113 |
| `windows_powershell_download_recorded_malicious.json` | frack113 |
| `windows_powershell_remote_recorded_ignore.json` | frack113 |
| `windows_registry_policy_recorded_ignore.json` | frack113 |
| `windows_registry_runonce_recorded_malicious.json` | frack113 |
| `windows_schtasks_recorded_ignore.json` | Swachchhanda Shrawan Poudel (Nextron Systems) |
| `windows_schtasks_recorded_malicious.json` | frack113 |
| `windows_wscript_outbound_recorded_malicious.json` | frack113 |

**License.** SigmaHQ says that the content of its repository is released under the [Detection Rule License (DRL) 1.1](https://github.com/SigmaHQ/Detection-Rule-License). Its LICENSE file names the rules, and doesn't mention the regression data separately. We treat these events as covered by the DRL 1.1 too: we name the authors, link to the originals and to the license. The MIT license of SIGIL doesn't apply to them.

**What was changed.** Only the part `Event.EventData` of each original was kept, without the outer part with details about the log itself. Port numbers were changed from numbers to text, as in the other samples. Description, log source and `should_match_rules` were added for SIGIL. All other values are as recorded.
