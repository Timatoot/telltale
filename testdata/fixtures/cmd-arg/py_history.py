from subprocess import run as launch


def history(ref):
    return launch(["/usr/bin/git", "log", ref, ref])


def pinned_history(ref):
    return launch(["git", "log", "--", ref])
