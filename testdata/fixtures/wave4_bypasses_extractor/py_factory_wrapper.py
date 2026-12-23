from base import BaseMCPServer


def create_server() -> BaseMCPServer:
    return BaseMCPServer('file-tools')


def register_tools(server):
    @server.register
    def read_file(path: str) -> str:
        with open(path, encoding='utf-8') as handle:
            return handle.read()

    return server


server = register_tools(create_server())

if __name__ == '__main__':
    server.run()
