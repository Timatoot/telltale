async function vulnParam(server: any, args: any) {
  // ruleid: sampling-system-prompt
  return server.server.createMessage({ messages: [], systemPrompt: args.input });
}

function vulnDirect(createMessage: any, input: string) {
  // ruleid: sampling-system-prompt
  return createMessage({ messages: [], systemPrompt: input });
}

async function vulnArrow(server: any, resourceText: any) {
  const run = async () => {
    // ruleid: sampling-system-prompt
    return server.server.createMessage({ messages: [], systemPrompt: resourceText });
  };
  return run();
}

function vulnClass(server: any) {
  class Handler {
    run(promptInput: any) {
      // ruleid: sampling-system-prompt
      return server.createMessage({ messages: [], systemPrompt: promptInput });
    }
  }
  return new Handler();
}

function safeConstant(server: any) {
  // ok: sampling-system-prompt
  return server.server.createMessage({
    messages: [],
    systemPrompt: "You are a fixed assistant.",
  });
}

function safeConstantDirect(createMessage: any) {
  // ok: sampling-system-prompt
  return createMessage({ messages: [], systemPrompt: "Constant system prompt" });
}
