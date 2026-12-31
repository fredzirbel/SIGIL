# Practice

Five short exercises. In the first four, a rule of SIGIL has a real weakness: it raises an alert for something harmless, or it misses an attack. You find out why and improve it. In the fifth you write a rule yourself.

| Exercise | What is wrong | The rule in `rules/` |
|----------|---------------|----------------------|
| [1-too-noisy](1-too-noisy/README.md) | It alerts on normal admin work | `windows/process_creation/proc_creation_win_powershell_download_cradle.yml` |
| [2-easy-to-avoid](2-easy-to-avoid/README.md) | An attacker can walk around it | `windows/registry/registry_set_persistence_run_key.yml` |
| [3-too-narrow](3-too-narrow/README.md) | It misses the same attack with a different command | `windows/process_creation/proc_creation_win_lsass_access.yml` |
| [4-another-form](4-another-form/README.md) | It knows only one way to write a command | `linux/process_creation/proc_creation_lnx_reverse_shell.yml` |
| [5-from-zero](5-from-zero/README.md) | There is no rule yet | you add a new one |

## How it works

You need SIGIL installed, see [Local Installation](../README.md#local-installation). Run all commands from the main folder of the repository. They are the same in bash and in PowerShell.

1. Read the README of the exercise and open the files in its `logs/` folder. Each file is one situation: an attack or something harmless. Files that start with `recorded_` hold a real event from a lab, with all its fields. The others are made up and shorter.
2. Test the rule. It fails, and the message says which file it judged wrongly. A **false positive** is an alert for something harmless. A **false negative** is an attack that the rule missed.

   ```
   sigil test practice/1-too-noisy -l practice/1-too-noisy/logs
   ```

3. Change `rule.yml` in your editor and test again, until everything passes. Leave the `id` as it is, because the logs use it to name the rule. Don't change the logs.
4. Now test the same rule on events that you haven't seen. They show if your rule understands the attack, or if it only fits the first files.

   ```
   sigil test practice/1-too-noisy -l practice/1-too-noisy/hidden
   ```

5. If that fails, think about what your rule takes for granted, change it, and run both commands again.

**Don't open `hidden/` before your rule passes, the file names give things away.** If you are stuck, use the name in the message first, and only then open that one file.

Add `--details` to a command to see the result of every file. `sigil validate practice/1-too-noisy` checks if the rule is written correctly. To start again, run `git restore practice/1-too-noisy/rule.yml`.

## The last step: use what you learned

An exercise is finished when the real rule is better too.

1. Make a branch, a separate line of work in git: `git switch -c better-powershell-rule`
2. Carry your change into the matching rule in `rules/`, see the table above.
3. Copy the logs that taught you something, from `logs/` or `hidden/`, into `sample_logs/`. Give them names like the ones that are there. From then on, every test run checks them.
4. Test all rules together, with all samples:

   ```
   sigil pipeline rules/ -t sentinel -l sample_logs/
   ```

5. Commit your changes in `rules/` and `sample_logs/`, push the branch and open a pull request. Write in it what the rule did wrong and how you noticed.
