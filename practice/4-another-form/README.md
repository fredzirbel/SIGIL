# 4. Another form

## The situation

"Someone took over two of our Linux servers with the same trick. Netcat, a small tool that sends data over the network, connected to the attacker and handed over a shell, the program that runs typed commands. That is called a reverse shell. We got an alert for the first server, but not for the second."

## What to reach

The rule finds both attacks. It stays quiet when an admin uses netcat to check a connection, or copies files to another server.

The rule: `rule.yml` in this folder is a copy of [`rules/linux/process_creation/proc_creation_lnx_reverse_shell.yml`](../../rules/linux/process_creation/proc_creation_lnx_reverse_shell.yml).

Test it on the logs that you can see:

```
sigil test practice/4-another-form -l practice/4-another-form/logs
```

When that passes, test it on the hidden ones:

```
sigil test practice/4-another-form -l practice/4-another-form/hidden
```

<details>
<summary>A hint, if you are stuck</summary>

Write the two attack commands below each other. What do they have in common, and what does the rule expect on top of that? The part about [lists and maps](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md#lists) explains when all values must match and when one is enough.

</details>

## After it passes

An attacker copies netcat to a file with another name and uses that. Does your rule still find it, and what else in the event could give it away?

Then do [the last step](../README.md#the-last-step-use-what-you-learned).
