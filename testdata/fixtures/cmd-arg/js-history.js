const { execFile: run } = require("child_process");

exports.history = function (ref) {
    return run("git", ["log", ref]);
};

exports.pinnedHistory = function (ref) {
    return run("git", ["log", "--", ref]);
};
