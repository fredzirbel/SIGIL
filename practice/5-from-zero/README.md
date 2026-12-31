# 5. From zero

## The situation

"Ransomware hit a company that we know. Ransomware locks all files and asks for money. Just before that, it deleted the shadow copies, the backup copies that Windows keeps on the same disk. They sent us the event. Can you write a rule, so that we notice it in time?"

## What to reach

The rule finds a program call that deletes shadow copies, also with other options than in the one attack that you can see. It stays quiet when an admin looks at the copies, makes one, or only works with a text about them.

Make a new file `practice/5-from-zero/rule.yml`. The rules in the other exercises show how one looks. Fill in:

- `title`: what the rule finds, in a few words
- `id`: `a2105bbb-4e13-408f-b4f6-8f9c5ac2a360`. Use exactly this one, because the logs name it
- `status`: `experimental`, because the rule is new
- `level`: how serious an alert is, from `low` to `critical`
- `description`: one or two sentences for the person who gets the alert
- `author` and `date`: your name, and today as `YYYY-MM-DD`
- `tags`: the goal and the technique of the attacker, from the public list MITRE ATT&CK. Here they are `attack.impact` and `attack.t1490`
- `logsource`: which kind of log the rule reads. Look at `log_source` in the logs
- `detection`: your work. One or more selections, and a `condition` that says how to combine them
- `falsepositives`: when could an alert be harmless?

Check your file with `sigil validate practice/5-from-zero`. In the last step, it goes into `rules/windows/process_creation/` with a name like the ones there.

The rule: there is none yet. Without it, both commands fail and say that there are no rule files.

Test it on the logs that you can see:

```
sigil test practice/5-from-zero -l practice/5-from-zero/logs
```

When that passes, test it on the hidden ones:

```
sigil test practice/5-from-zero -l practice/5-from-zero/hidden
```

<details>
<summary>A hint, if you are stuck</summary>

Cover the command in the attack with your hand and uncover it word by word. Which parts does the attacker need, and which could be different next time? The [Sigma specification](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md) explains each part of a rule.

</details>

## After it passes

Which other programs on Windows can delete the same copies, and what would your rule do about them?

Then do [the last step](../README.md#the-last-step-use-what-you-learned).
