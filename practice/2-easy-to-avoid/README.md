# 2. Easy to avoid

## The situation

"A user installed a game from an unknown website. Now a strange program starts every time he signs in. It is in the Run key, the place in the Windows registry that lists programs to start at sign-in, and we have a rule for exactly that. Why was there no alert?"

## What to reach

The rule finds every program that has no good reason to write to the Run key. It still stays quiet for Windows Installer and for installed programs that update themselves.

The rule: `rule.yml` in this folder is a copy of [`rules/windows/registry/registry_set_persistence_run_key.yml`](../../rules/windows/registry/registry_set_persistence_run_key.yml).

Test it on the logs that you can see:

```
sigil test practice/2-easy-to-avoid -l practice/2-easy-to-avoid/logs
```

When that passes, test it on the hidden ones:

```
sigil test practice/2-easy-to-avoid -l practice/2-easy-to-avoid/hidden
```

<details>
<summary>A hint, if you are stuck</summary>

The rule makes an exception for programs that it trusts. What is its proof that a program is really the trusted one? Could an attacker copy that proof?

</details>

## After it passes

Your rule still trusts some programs. What would an attacker need to be able to do to misuse that trust?

Then do [the last step](../README.md#the-last-step-use-what-you-learned).
