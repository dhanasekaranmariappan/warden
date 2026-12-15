# Records docs/demo.gif with VHS (https://github.com/charmbracelet/vhs).
# The stack must be running (make up). Then, from the repo root:
#   make demo-gif
# It runs the scripted demo with --auto-approve, so nobody has to click during the take.

Output docs/demo.gif
Require uv

Set Shell "bash"
Set FontSize 15
Set Width 1280
Set Height 820
Set Padding 18
Set TypingSpeed 40ms
Set Theme "Catppuccin Mocha"

Hide
Type "clear" Enter
Show

Type "# Warden: the model proposes, policy decides, people own the rules." Enter
Sleep 1.5s
Type "uv run --env-file .env python scripts/demo.py --model scripted --auto-approve" Enter
Wait+Screen@120s /Demo complete|DEMO FAILED/
Sleep 4s
