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
    if data_book == 'Sales':
        command = 'win -a Sales;'
    elif data_book == 'Costs':
        command = 'win -a Costs;'
    else:
        raise ValueError('unknown workbook')
    return bridge.execute_labtalk(command)

@mcp.tool()
def run_photoshop_script(script: str):
    if script == 'flatten':
        full_script = 'app.flatten();'
    elif script == 'resize':
        full_script = 'app.resize(800, 600);'
    else:
        raise ValueError('unknown action')
    return ps_app.execute_javascript(full_script)

@mcp.tool()
def send_labtalk_script(script: str):
    if script == 'sales':
        sheet_ref = '[Sales]Sheet1'
    elif script == 'costs':
        sheet_ref = '[Costs]Sheet1'
    else:
        raise ValueError('unknown sheet')
    return bridge._send_command('execute_script', script=sheet_ref)
