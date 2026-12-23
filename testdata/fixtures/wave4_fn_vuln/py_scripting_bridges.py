from mcp.server.fastmcp import FastMCP

mcp = FastMCP('labtalk-bridge')

class LabTalkBridge:
    def execute_labtalk(self, command):
        return command
    def _send_command(self, name, script=None):
        return script

class PhotoshopBridge:
    def execute_javascript(self, script):
        return script
    def doJavaScript(self, script):
        return script

ps_app = PhotoshopBridge()
bridge = LabTalkBridge()

@mcp.tool()
def activate_workbook(data_book: str):
    command = f'win -a {data_book};'
    return bridge.execute_labtalk(command)

@mcp.tool()
def run_photoshop_script(script: str):
    full_script = 'app.activeDocument.title = ' + script
    return ps_app.execute_javascript(full_script)

@mcp.tool()
def send_labtalk_script(script: str):
    sheet_ref = f'[{script}]Sheet1'
    return bridge._send_command('execute_script', script=sheet_ref)
