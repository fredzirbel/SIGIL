# 3. Too narrow

## The situation

"Last week someone copied the memory of LSASS, the part of Windows that keeps the passwords of signed-in users. They used ProcDump, a normal tool from Microsoft that saves the memory of a program to a file. We have a rule for that, and it works when I try it. But it missed the real attack."

## What to reach

The rule finds the missed attack too. It stays quiet when developers use ProcDump on their own programs.

The team agreed on one thing: if an event doesn't show which program was copied, they want an alert and will look for themselves.

The rule: `rule.yml` in this folder is a copy of [`rules/windows/process_creation/proc_creation_win_lsass_access.yml`](../../rules/windows/process_creation/proc_creation_win_lsass_access.yml).

Test it on the logs that you can see:

```
sigil test practice/3-too-narrow -l practice/3-too-narrow/logs
```

When that passes, test it on the hidden ones:

```
sigil test practice/3-too-narrow -l practice/3-too-narrow/hidden
```

<details>
<summary>A hint, if you are stuck</summary>

What must be in the command before the rule reacts? What does the missed command have in that place? Microsoft's [page about ProcDump](https://learn.microsoft.com/en-us/sysinternals/downloads/procdump) explains every part of the command.

</details>

## After it passes

Some of the new alerts will be harmless. Which fields of the event would help you to decide quickly?

Then do [the last step](../README.md#the-last-step-use-what-you-learned).
