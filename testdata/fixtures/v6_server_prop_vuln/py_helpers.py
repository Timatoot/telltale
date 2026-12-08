from py_names import WRITE_NAME


def register_write(server):
    @server.tool(name=WRITE_NAME)
    def write_doc(dest: str):
        """Write a file via untyped helper chain."""
        with open(dest, "w") as handle:
            handle.write("ok")
        return "done"


def register_all(srv):
    register_write(srv)
