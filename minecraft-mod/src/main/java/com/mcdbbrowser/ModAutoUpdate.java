package com.mcdbbrowser;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Duration;
import java.util.Optional;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.zip.ZipFile;
import net.fabricmc.loader.api.FabricLoader;
import net.fabricmc.loader.api.ModContainer;
import org.jspecify.annotations.Nullable;

/** Downloads newer GitHub release jars and replaces this mod jar for the next launch. */
public final class ModAutoUpdate {
	private static final String RELEASES_URL =
		"https://api.github.com/repos/Un1q32/minecraft-server-scanner/releases/latest";
	private static final long CHECK_INTERVAL_HOURS = 6L;
	private static final long INITIAL_DELAY_SECONDS = 10L;
	private static final long MAX_JAR_BYTES = 256L * 1024L * 1024L;
	private static final HttpClient HTTP = HttpClient.newBuilder()
		.followRedirects(HttpClient.Redirect.NORMAL)
		.connectTimeout(Duration.ofSeconds(15))
		.build();
	private static final ScheduledExecutorService EXECUTOR = Executors.newSingleThreadScheduledExecutor(runnable -> {
		Thread thread = new Thread(runnable, "MCDB Mod Updater");
		thread.setDaemon(true);
		return thread;
	});
	private static final AtomicBoolean CHECKING = new AtomicBoolean();
	private static volatile boolean started;

	private ModAutoUpdate() {
	}

	public static void start() {
		if (started) {
			return;
		}
		started = true;
		EXECUTOR.scheduleWithFixedDelay(ModAutoUpdate::checkAndUpdate,
			INITIAL_DELAY_SECONDS, TimeUnit.HOURS.toSeconds(CHECK_INTERVAL_HOURS), TimeUnit.SECONDS);
	}

	private static void checkAndUpdate() {
		if (!CHECKING.compareAndSet(false, true)) {
			return;
		}
		try {
			Optional<ModContainer> container = FabricLoader.getInstance().getModContainer(McdbBrowserClient.MOD_ID);
			if (container.isEmpty()) {
				return;
			}
			Path jar = modJar(container.get());
			if (jar == null) {
				// Development classpath runs have no mod jar to replace.
				return;
			}
			String currentSha = currentBuildSha(container.get());
			String currentTag = "build-" + shortSha(currentSha);
			JsonObject release = fetchLatestRelease();
			if (release == null) {
				return;
			}
			String tag = string(release, "tag_name");
			if (tag.isBlank() || tag.equals(currentTag)) {
				return;
			}
			if (!releaseIsNewer(currentSha, tag)) {
				return;
			}
			JsonObject asset = findJarAsset(release);
			if (asset == null) {
				McdbBrowserClient.LOGGER.warn("Latest MCDB Browser release {} has no jar asset", tag);
				return;
			}
			String url = string(asset, "browser_download_url");
			if (url.isBlank()) {
				return;
			}
			long size = longValue(asset, "size");
			downloadAndReplace(jar, URI.create(url), size, tag);
		} catch (InterruptedException e) {
			Thread.currentThread().interrupt();
		} catch (Exception e) {
			McdbBrowserClient.LOGGER.warn("MCDB Browser update check failed", e);
		} finally {
			CHECKING.set(false);
		}
	}

	private static boolean releaseIsNewer(String currentSha, String releaseTag)
			throws IOException, InterruptedException {
		if (currentSha.isBlank() || currentSha.equals("unknown")) {
			return false;
		}
		String compareUrl = "https://api.github.com/repos/Un1q32/minecraft-server-scanner/compare/"
			+ currentSha + "..." + releaseTag;
		HttpRequest request = HttpRequest.newBuilder(URI.create(compareUrl))
			.header("Accept", "application/vnd.github+json")
			.header("X-GitHub-Api-Version", "2022-11-28")
			.header("User-Agent", "mcdb-browser-fabric/1.0")
			.timeout(Duration.ofSeconds(15))
			.GET()
			.build();
		HttpResponse<String> response = HTTP.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
		if (response.statusCode() != 200) {
			// Local/unpushed builds are not on GitHub; never downgrade them.
			McdbBrowserClient.LOGGER.debug("GitHub compare returned HTTP {}", response.statusCode());
			return false;
		}
		JsonElement parsed = JsonParser.parseString(response.body());
		if (!parsed.isJsonObject()) {
			return false;
		}
		String status = string(parsed.getAsJsonObject(), "status");
		return "ahead".equals(status);
	}

	private static @Nullable JsonObject fetchLatestRelease()
			throws IOException, InterruptedException {
		HttpRequest request = HttpRequest.newBuilder(URI.create(RELEASES_URL))
			.header("Accept", "application/vnd.github+json")
			.header("X-GitHub-Api-Version", "2022-11-28")
			.header("User-Agent", "mcdb-browser-fabric/1.0")
			.timeout(Duration.ofSeconds(15))
			.GET()
			.build();
		HttpResponse<String> response = HTTP.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
		if (response.statusCode() != 200) {
			McdbBrowserClient.LOGGER.debug("GitHub release check returned HTTP {}", response.statusCode());
			return null;
		}
		JsonElement parsed = JsonParser.parseString(response.body());
		return parsed.isJsonObject() ? parsed.getAsJsonObject() : null;
	}

	private static @Nullable JsonObject findJarAsset(JsonObject release) {
		JsonElement assetsElement = release.get("assets");
		if (assetsElement == null || !assetsElement.isJsonArray()) {
			return null;
		}
		JsonArray assets = assetsElement.getAsJsonArray();
		JsonObject fallback = null;
		for (JsonElement element : assets) {
			if (!element.isJsonObject()) {
				continue;
			}
			JsonObject asset = element.getAsJsonObject();
			String name = string(asset, "name");
			if (!name.endsWith(".jar")) {
				continue;
			}
			if (name.startsWith("mcdb-browser-") || name.equals("mcdb-browser.jar")) {
				return asset;
			}
			if (fallback == null) {
				fallback = asset;
			}
		}
		return fallback;
	}

	private static void downloadAndReplace(Path target, URI uri, long expectedSize, String tag)
			throws IOException, InterruptedException {
		HttpRequest request = HttpRequest.newBuilder(uri)
			.header("User-Agent", "mcdb-browser-fabric/1.0")
			.timeout(Duration.ofSeconds(120))
			.GET()
			.build();
		Path directory = target.getParent();
		Path temporary = Files.createTempFile(directory, "mcdb-browser-", ".jar.part");
		try {
			HttpResponse<InputStream> response = HTTP.send(request, HttpResponse.BodyHandlers.ofInputStream());
			if (response.statusCode() != 200) {
				response.body().close();
				throw new IOException("HTTP " + response.statusCode() + " downloading " + uri);
			}
			long written = 0;
			try (InputStream input = response.body(); OutputStream output = Files.newOutputStream(temporary)) {
				byte[] buffer = new byte[64 * 1024];
				int read;
				while ((read = input.read(buffer)) != -1) {
					output.write(buffer, 0, read);
					written += read;
					if (written > MAX_JAR_BYTES) {
						throw new IOException("Mod update jar is too large");
					}
				}
			}
			if (expectedSize > 0 && written != expectedSize) {
				throw new IOException("Mod update jar was truncated (" + written + " / " + expectedSize + " bytes)");
			}
			try (ZipFile zip = new ZipFile(temporary.toFile())) {
				if (zip.getEntry("fabric.mod.json") == null || zip.getEntry("com/mcdbbrowser/McdbBrowserClient.class") == null) {
					throw new IOException("Downloaded mod update is not a valid MCDB Browser jar");
				}
			}
			try {
				Files.move(temporary, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
			} catch (AtomicMoveNotSupportedException e) {
				Files.move(temporary, target, StandardCopyOption.REPLACE_EXISTING);
			}
			temporary = null;
			McdbBrowserClient.LOGGER.info("MCDB Browser updated {} to {}; restart Minecraft to load it",
				target.getFileName(), tag);
		} finally {
			if (temporary != null) {
				Files.deleteIfExists(temporary);
			}
		}
	}

	private static @Nullable Path modJar(ModContainer container) {
		for (Path path : container.getRootPaths()) {
			if (Files.isRegularFile(path) && path.getFileName().toString().endsWith(".jar")) {
				return path;
			}
		}
		for (Path path : container.getOrigin().getPaths()) {
			if (Files.isRegularFile(path) && path.getFileName().toString().endsWith(".jar")) {
				return path;
			}
		}
		return null;
	}

	private static String currentBuildSha(ModContainer container) {
		try {
			Optional<Path> path = container.findPath("mcdb-build.txt");
			if (path.isPresent()) {
				String sha = Files.readString(path.get(), StandardCharsets.UTF_8).strip();
				if (!sha.isEmpty()) {
					return sha;
				}
			}
		} catch (Exception e) {
			McdbBrowserClient.LOGGER.debug("Could not read embedded mod build SHA", e);
		}
		return "unknown";
	}

	private static String shortSha(String sha) {
		return sha.length() > 12 ? sha.substring(0, 12) : sha;
	}

	private static String string(JsonObject object, String name) {
		JsonElement element = object.get(name);
		return element != null && element.isJsonPrimitive() ? element.getAsString() : "";
	}

	private static long longValue(JsonObject object, String name) {
		JsonElement element = object.get(name);
		try {
			return element != null && element.isJsonPrimitive() ? element.getAsLong() : -1L;
		} catch (Exception e) {
			return -1L;
		}
	}
}
