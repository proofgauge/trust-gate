# trust-gate: beginner guide

This guide is for people who have never used a terminal. You do not need git or any programming knowledge.

**What trust-gate does:** before you let an AI coding agent (Grok Build, Claude Code, Cursor or Codex) work in a folder you downloaded, it reads that folder's agent settings and tells you if something could run commands on your computer, send your data somewhere, switch off the agent's "may I?" prompts, or hide instructions in invisible characters. It only reads files. It changes nothing and sends nothing.

## Words used here

- **Folder / project / repository**: a folder of code. A "repository" (or "repo") is the name for a project folder shared on sites such as GitHub.
- **Terminal**: a window where you type commands instead of clicking. It comes with every computer.
- **Node.js**: free software that runs programs written in JavaScript. trust-gate needs it.
- **AI agent**: an AI tool that can edit files and run commands for you.
- **Hook**: a command an AI agent runs by itself at set moments, for example when it starts.
- **API key / token / password**: a secret string that proves who you are to an online service. Anyone who has it can use the service as you (and be billed to you).
- **"Always allow" rule**: when an agent asks "may I run this?", the choice "Yes, don't ask again" saves the command in a settings file so it never asks again.
- **Git history**: git (the tool that keeps every past version of a project) remembers old versions of each file, even after you delete them.

## Before you start: install Node.js (once)

1. Go to [nodejs.org](https://nodejs.org/) and download the version marked **LTS**.
2. Open the downloaded file and click through the installer with the default choices.

## The 3 steps

### 1. Download

On the [trust-gate page](https://github.com/proofgauge/trust-gate), click the green **Code** button, then **Download ZIP**.

### 2. Unzip

- **Windows**: right-click the ZIP file → **Extract All** → **Extract**.
- **Mac**: double-click the ZIP file.

You now have a folder called `trust-gate-main`.

### 3. Open and run

Open a terminal in that folder:

- **Windows 11**: right-click the `trust-gate-main` folder → **Open in Terminal**.
- **Mac**: open the **Terminal** app (search "Terminal" with Spotlight), type `cd` and a space, drag the `trust-gate-main` folder into the window, and press Enter.

Type these two lines, pressing Enter after each:

~~~
npm install
npm start
~~~

The first line takes under a minute and downloads the one helper needed to build trust-gate. The second line starts the **guided mode**, which asks a few short questions:

1. **Language**: type `1` for English or `2` for Japanese.
2. **What to do**: type `2` the first time to see the demo. It checks a safe and a risky sample and shows what a warning looks like. Run `npm start` again and type `1` to check your own folder.
3. **Which folder**: drag the folder you want to check into the terminal window and press Enter.
4. **Your saved approvals** (optional): type `y` to also check the approvals your AI agents remember on this computer. Login and key files are never opened. Press Enter to skip.

## Keys saved inside "always allow" rules

If you ever typed a key or password inside a command and then chose "Yes, don't ask again", the agent saved that key in a settings file. trust-gate looks for this. If it finds one, the report says **which kind of key** it is (the key itself is always hidden) and what to do first: **replace the key at the service that issued it** (log in to that service, create a new key, and delete the old one), then remove it from the rule.

- **WARN**: the key is in a file on this computer only.
- **FAIL**: the file is committed to git (the project's shared history), so other people may be able to read the key. Treat the key as leaked.

To also look for keys that were saved once and removed later, run trust-gate from a terminal with `--git-history` (for example `node dist/cli.js <folder> --git-history`). This only reads; it never changes your project.

## Reading the result

| Result | What it means | What to do |
|---|---|---|
| **PASS** | Nothing risky was found in the files checked. | You can go ahead, but stay alert. PASS is not a promise of safety. |
| **WARN** | Nothing clearly dangerous, but something to look at. | Read each item. It says why it matters and what to check. |
| **FAIL** | Something can run commands, send data out, remove prompts or hide instructions. | Do not trust the folder until you understand every FAIL item. |
| **INCONCLUSIVE** | A file could not be read, or the git history could not be fully searched. | Treat it as not checked. Look at the file named in the result. |

A full report is saved as `trust-gate-report/report.html` inside the trust-gate folder. Double-click it to open it in your browser. It works offline.

## If something goes wrong

- **"npm is not recognized" / "command not found: npm"**: Node.js is not installed yet, or the terminal was opened before installing. Install Node.js, close the terminal and open it again.
- **"Cannot find this folder"**: drag the folder itself (not a file inside it) into the window.
- **You want to stop**: press Ctrl + C.

## Disclaimer

trust-gate is provided "as is", without warranty of any kind. It is a static check that only reads files: it cannot guarantee that a repository is safe, and a PASS covers only the files and rules checked in that run. AI agent configuration formats and rules change, and the formats this tool relies on can change too. The author accepts no liability for any damage, data loss, leaked API keys or other secrets, or any resulting claims.
