package com.mcdbbrowser;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import com.google.gson.Gson;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.jspecify.annotations.Nullable;
import org.sqlite.SQLiteConfig;
import org.sqlite.SQLiteDataSource;
import org.sqlite.SQLiteOpenMode;

/**
 * Runs the bundled mcscan.py commands used by the Rescan, Recheck Whitelist,
 * Sync DB and Op Finder buttons. The scanner keeps its own servers.db and
 * netdb.json in the extracted mcdbbrowser/scanner directory.
 */
final class ScannerRunner {
	private static final int SCAN_TIMEOUT_SECONDS = 180;
	private static final int WHITELIST_TIMEOUT_SECONDS = 300;
	private static final int SYNC_TIMEOUT_SECONDS = 300;
	private static final int MAX_STATUS_CHARS = 120;
	private static final String CREDENTIALS_HINT =
		"Set the shared DB URL and token in Settings > Shared DB Credentials";
	private static final Gson GSON = new Gson();

	private static final ExecutorService WORKER = Executors.newSingleThreadExecutor(runnable -> {
		Thread thread = new Thread(runnable, "MCDB Scanner");
		thread.setDaemon(true);
		return thread;
	});
	/** Interactive Op Finder/Seen Coords runs must not queue behind syncs. */
	private static final ExecutorService FINDER = Executors.newCachedThreadPool(runnable -> {
		Thread thread = new Thread(runnable, "MCDB Finder");
		thread.setDaemon(true);
		return thread;
	});

	private ScannerRunner() {
	}

	record Result(boolean ok, String message) {
	}

	record OpFinderEvent(String type, String name, String outcome, String message) {
	}

	static CompletableFuture<Result> rescan(String address, Consumer<String> progress) {
		return CompletableFuture.supplyAsync(() -> {
			Result scan = runStep(List.of("--rescan", address), SCAN_TIMEOUT_SECONDS, progress);
			return scan.ok()
				? new Result(true, "Rescanned " + address)
				: scan;
		}, WORKER);
	}

	static CompletableFuture<Result> recheckWhitelist(String address, Consumer<String> progress) {
		return CompletableFuture.supplyAsync(() -> {
			Result check = runStep(List.of("--recheck-whitelist", address),
				WHITELIST_TIMEOUT_SECONDS, progress);
			if (!check.ok()) {
				return check;
			}
			Result sync = runStep(List.of("--sync"), SYNC_TIMEOUT_SECONDS, progress);
			return sync.ok()
				? new Result(true, "Whitelist checked for " + address + " and synced")
				: new Result(false, "Whitelist check finished, but sync failed: " + sync.message());
		}, WORKER);
	}

	/** Store a whitelist verdict observed from the real client join, then publish it. */
	static CompletableFuture<Result> setWhitelist(String address, String label, Consumer<String> progress) {
		return CompletableFuture.supplyAsync(() -> {
			Result update = runStep(List.of("--set-whitelist", address, label),
				SCAN_TIMEOUT_SECONDS, progress);
			if (!update.ok()) {
				return update;
			}
			Result sync = runStep(List.of("--sync"), SYNC_TIMEOUT_SECONDS, progress);
			return sync.ok()
				? new Result(true, "Whitelist saved for " + address)
				: new Result(false, "Whitelist saved locally, but sync failed: " + sync.message());
		}, WORKER);
	}

	/** Read the full scanner-local row after a rescan. */
	static CompletableFuture<@Nullable ServerRecord> storedServer(String address) {
		return CompletableFuture.supplyAsync(() -> {
			Path database = BundledScanner.directory().resolve("servers.db");
			if (!Files.isRegularFile(database)) {
				return null;
			}
			SQLiteConfig config = new SQLiteConfig();
			config.setReadOnly(true);
			config.setOpenMode(SQLiteOpenMode.OPEN_URI);
			SQLiteDataSource source = new SQLiteDataSource(config);
			source.setUrl("jdbc:sqlite:" + database.toAbsolutePath().toUri() + "?mode=ro");
			String sql = "SELECT ip_port, motd, players_online, max_players, version,"
				+ " protocol, cracked, whitelist, first_seen, last_seen, times_seen,"
				+ " players_now, players_ever, online FROM servers"
				+ " WHERE ip_port = ? LIMIT 1";
			try (Connection connection = source.getConnection();
				 PreparedStatement statement = connection.prepareStatement(sql)) {
				statement.setString(1, address);
				try (ResultSet rs = statement.executeQuery()) {
					return rs.next() ? ServerRecord.fromRow(rs) : null;
				}
			} catch (Exception e) {
				McdbBrowserClient.LOGGER.warn("Could not read the rescanned server {}", address, e);
				return null;
			}
		}, WORKER);
	}

	/** Store a cracked verdict observed from the real client join, then publish it. */
	static CompletableFuture<Result> setCracked(String address, String label, Consumer<String> progress) {
		return CompletableFuture.supplyAsync(() -> {
			Result update = runStep(List.of("--set-cracked", address, label),
				SCAN_TIMEOUT_SECONDS, progress);
			if (!update.ok()) {
				return update;
			}
			Result sync = runStep(List.of("--sync"), SYNC_TIMEOUT_SECONDS, progress);
			return sync.ok()
				? new Result(true, "Cracked verdict saved for " + address)
				: new Result(false, "Cracked verdict saved locally, but sync failed: " + sync.message());
		}, WORKER);
	}

	/** Read the full scanner-local row after a rescan. */
	static CompletableFuture<@Nullable String> storedWhitelist(String address) {
		return CompletableFuture.supplyAsync(() -> {
			Path directory = BundledScanner.directory();
			Path database = directory.resolve("servers.db");
			if (!Files.isRegularFile(database)) {
				return null;
			}
			SQLiteConfig config = new SQLiteConfig();
			config.setReadOnly(true);
			config.setOpenMode(SQLiteOpenMode.OPEN_URI);
			SQLiteDataSource source = new SQLiteDataSource(config);
			source.setUrl("jdbc:sqlite:" + database.toAbsolutePath().toUri() + "?mode=ro");
			try (Connection connection = source.getConnection();
				 PreparedStatement statement = connection.prepareStatement(
					 "SELECT whitelist FROM server_state WHERE ip_port = ?")) {
				statement.setString(1, address);
				try (ResultSet rs = statement.executeQuery()) {
					return rs.next() ? rs.getString(1) : null;
				}
			} catch (Exception e) {
				McdbBrowserClient.LOGGER.warn("Could not read the scanner whitelist for {}", address, e);
				return null;
			}
		}, WORKER);
	}

	static CompletableFuture<Result> sync(Consumer<String> progress) {
		return CompletableFuture.supplyAsync(() -> {
			if (!BundledScanner.loadCredentials().configured()) {
				return new Result(false, CREDENTIALS_HINT);
			}
			Result sync = runStep(List.of("--sync"), SYNC_TIMEOUT_SECONDS, progress);
			return sync.ok() ? new Result(true, "Shared DB synced") : sync;
		}, WORKER);
	}

	static CompletableFuture<Result> findOps(String address, List<String> names,
	                                         boolean stopOnOp, List<String> opCommands,
	                                         Consumer<OpFinderEvent> listener) {
		return CompletableFuture.supplyAsync(() -> {
			Path directory = scannerDirectory();
			if (directory == null) {
				return new Result(false, "Set the scanner directory in Settings (the folder containing mcscan.py)");
			}
			List<String> args = new ArrayList<>();
			args.add("--op-finder");
			args.add(address);
			args.add(String.join(",", names));
			if (!stopOnOp) {
				args.add("--op-finder-continue");
			}
			for (String opCommand : opCommands) {
				if (opCommand == null || opCommand.isBlank()) {
					continue;
				}
				args.add("--op-finder-command");
				args.add(opCommand.strip());
			}
			return runFinder(directory, args, names.size(), "Op Finder", listener);
		}, FINDER);
	}

	static CompletableFuture<Result> findCoords(String address, List<String> names,
	                                            Consumer<OpFinderEvent> listener) {
		return CompletableFuture.supplyAsync(() -> {
			Path directory = scannerDirectory();
			if (directory == null) {
				return new Result(false, "Set the scanner directory in Settings (the folder containing mcscan.py)");
			}
			List<String> args = new ArrayList<>();
			args.add("--seen-coords");
			args.add(address);
			args.add(String.join(",", names));
			return runFinder(directory, args, names.size(), "Seen coordinates", listener);
		}, FINDER);
	}

	private static Result runFinder(Path directory, List<String> args, int nameCount,
	                                String label, Consumer<OpFinderEvent> listener) {
		List<String> command = new ArrayList<>();
		command.addAll(pythonCommand());
		command.add("mcscan.py");
		command.addAll(args);

		Process process;
		try {
			process = new ProcessBuilder(command)
				.directory(directory.toFile())
				.redirectErrorStream(true)
				.start();
		} catch (IOException e) {
			return new Result(false, "Could not start " + String.join(" ", command) + ": " + e.getMessage());
		}

		int timeoutSeconds = Math.max(120, Math.min(1800, nameCount * 25 + 60));
		CompletableFuture<Result> done = new CompletableFuture<>();
		CompletableFuture<String> output = CompletableFuture.supplyAsync(
			() -> readOpOutput(process.getInputStream(), listener, done, label));
		try {
			if (!process.waitFor(timeoutSeconds, TimeUnit.SECONDS)) {
				process.destroyForcibly();
				try {
					output.get(1, TimeUnit.SECONDS);
				} catch (Exception ignored) {
					// Process was killed; the timeout is the useful error.
				}
				return new Result(false, label + " timed out after " + timeoutSeconds + "s");
			}
			String text = output.get(5, TimeUnit.SECONDS);
			Result result = done.getNow(null);
			if (result != null) {
				return result;
			}
			return new Result(false, lastLine(text, "exit code " + process.exitValue()));
		} catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			process.destroyForcibly();
			return new Result(false, "Interrupted");
		} catch (Exception e) {
			process.destroyForcibly();
			Throwable cause = e instanceof CompletionException && e.getCause() != null ? e.getCause() : e;
			return new Result(false, cause.getMessage() == null ? cause.getClass().getSimpleName() : cause.getMessage());
		}
	}

	private static String readOpOutput(InputStream stream, Consumer<OpFinderEvent> listener,
	                                   CompletableFuture<Result> done, String label) {
		StringBuilder tail = new StringBuilder();
		try (BufferedReader reader = new BufferedReader(new InputStreamReader(stream, StandardCharsets.UTF_8))) {
			String line;
			while ((line = reader.readLine()) != null) {
				line = line.strip();
				if (line.isEmpty()) {
					continue;
				}
				tail.append(line).append('\n');
				if (tail.length() > 4096) {
					tail.delete(0, tail.length() - 4096);
				}
				if (!line.startsWith("{")) {
					continue;
				}
				try {
					JsonObject object = JsonParser.parseString(line).getAsJsonObject();
					String event = stringMember(object, "event");
					if ("result".equals(event)) {
						listener.accept(new OpFinderEvent("result", stringMember(object, "name"),
							stringMember(object, "outcome"), stringMember(object, "message")));
					} else if ("status".equals(event)) {
						listener.accept(new OpFinderEvent("status", "", "", stringMember(object, "message")));
					} else if ("done".equals(event)) {
						boolean ok = object.has("ok") && !object.get("ok").isJsonNull()
							&& object.get("ok").getAsBoolean();
						String error = stringMember(object, "error");
						done.complete(new Result(ok,
							ok ? label + " complete" : (error.isEmpty() ? label + " failed" : error)));
					}
				} catch (RuntimeException ignored) {
					// Keep malformed lines in tail for the final error message.
				}
			}
		} catch (IOException e) {
			// The process is gone; the exit code or JSON done event is the signal.
		}
		return tail.toString();
	}

	private static String stringMember(JsonObject object, String name) {
		try {
			return object.has(name) && !object.get(name).isJsonNull()
				? object.get(name).getAsString() : "";
		} catch (RuntimeException e) {
			return "";
		}
	}

	private static Result runStep(List<String> args, int timeoutSeconds, Consumer<String> progress) {
		Path directory = scannerDirectory();
		if (directory == null) {
			return new Result(false, "Set the scanner directory in Settings (the folder containing mcscan.py)");
		}

		List<String> command = new ArrayList<>();
		command.addAll(pythonCommand());
		command.add("mcscan.py");
		command.addAll(args);

		Process process;
		try {
			process = new ProcessBuilder(command)
				.directory(directory.toFile())
				.redirectErrorStream(true)
				.start();
		} catch (IOException e) {
			return new Result(false, "Could not start " + String.join(" ", command) + ": " + e.getMessage());
		}

		CompletableFuture<String> output = CompletableFuture.supplyAsync(
			() -> readOutput(process.getInputStream(), progress));
		try {
			if (!process.waitFor(timeoutSeconds, TimeUnit.SECONDS)) {
				process.destroyForcibly();
				return new Result(false, "Timed out after " + timeoutSeconds + "s");
			}
			String text = output.get(5, TimeUnit.SECONDS);
			if (process.exitValue() != 0) {
				String message = lastLine(text, "exit code " + process.exitValue());
				if (message.contains("netdb.json has no URL/token")
						|| message.contains("--init-db")) {
					message = CREDENTIALS_HINT;
				}
				return new Result(false, message);
			}
			return new Result(true, lastLine(text, "done"));
		} catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			process.destroyForcibly();
			return new Result(false, "Interrupted");
		} catch (Exception e) {
			process.destroyForcibly();
			Throwable cause = e instanceof CompletionException && e.getCause() != null ? e.getCause() : e;
			return new Result(false, cause.getMessage() == null ? cause.getClass().getSimpleName() : cause.getMessage());
		}
	}

	private static String readOutput(InputStream stream, Consumer<String> progress) {
		StringBuilder tail = new StringBuilder();
		try (BufferedReader reader = new BufferedReader(new InputStreamReader(stream, StandardCharsets.UTF_8))) {
			String line;
			while ((line = reader.readLine()) != null) {
				line = line.strip();
				if (line.isEmpty()) {
					continue;
				}
				if (line.contains("netdb.json has no URL/token")
						|| line.contains("--init-db")) {
					progress.accept(CREDENTIALS_HINT);
				} else {
					progress.accept(shorten(line));
				}
				tail.append(line).append('\n');
				if (tail.length() > 4096) {
					tail.delete(0, tail.length() - 4096);
				}
			}
		} catch (IOException e) {
			// The process is gone; the exit code below is the useful signal.
		}
		return tail.toString();
	}

	private static String lastLine(String text, String fallback) {
		String trimmed = text == null ? "" : text.strip();
		if (trimmed.isEmpty()) {
			return fallback;
		}
		int newline = trimmed.lastIndexOf('\n');
		return shorten(newline >= 0 ? trimmed.substring(newline + 1) : trimmed);
	}

	private static String shorten(String text) {
		return text.length() <= MAX_STATUS_CHARS ? text : text.substring(0, MAX_STATUS_CHARS) + "…";
	}

	private static List<String> pythonCommand() {
		String configured = McdbConfig.get().pythonCommand();
		if (configured == null || configured.isBlank()) {
			configured = System.getProperty("os.name", "").toLowerCase().contains("win")
				? "python" : "python3";
		}
		return List.of(configured.strip().split("\\s+"));
	}

	private static @Nullable Path scannerDirectory() {
		try {
			return BundledScanner.ensureExtracted();
		} catch (IOException e) {
			McdbBrowserClient.LOGGER.warn("Could not extract the bundled scanner", e);
		}
		// Advanced escape hatch: a real checkout can still be configured in
		// the JSON config, though normal users never need it.
		String configured = McdbConfig.get().scannerDir();
		if (configured != null && !configured.isBlank()) {
			Path path = Path.of(configured).toAbsolutePath().normalize();
			return Files.isRegularFile(path.resolve("mcscan.py")) ? path : null;
		}
		return null;
	}
}
