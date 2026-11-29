const std = @import("std");

// A standalone desktop tool, built apart from any injected library so nanoui
// (and the system GTK/OpenGL it pulls in) never enters the dependency graph of a
// library that embeds pouch. `zig build` makes the `trace_viewer` executable;
// `zig build run -- <file.ptrc>` builds and opens it.
pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const nanoui = b.dependency("nanoui", .{ .target = target, .optimize = optimize }).module("nanoui");
    const pouch = b.dependency("pouch", .{ .target = target, .optimize = optimize }).module("pouch");

    const exe = b.addExecutable(.{
        .name = "trace_viewer",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            // nanoui and pouch's Zydis layer both link libc.
            .link_libc = true,
            .imports = &.{
                .{ .name = "nanoui", .module = nanoui },
                .{ .name = "pouch", .module = pouch },
            },
        }),
    });
    b.installArtifact(exe);

    const run = b.addRunArtifact(exe);
    run.step.dependOn(b.getInstallStep());
    b.step("run", "Build and run the trace viewer (reopens the most recent trace)").dependOn(&run.step);

    const tests = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/recent.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
            .imports = &.{.{ .name = "pouch", .module = pouch }},
        }),
    });
    b.step("test", "Run the trace viewer unit tests").dependOn(&b.addRunArtifact(tests).step);
}
