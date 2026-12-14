package com.mcdbbrowser;

import java.util.List;
import java.util.Locale;
import java.util.concurrent.CompletionException;
import java.util.concurrent.atomic.AtomicBoolean;
import net.minecraft.ChatFormatting;
import net.minecraft.client.Minecraft;
import net.minecraft.network.chat.ClickEvent;
import net.minecraft.network.chat.Component;

/** Pause-menu action: join as each seen name and print its coordinates in chat. */
final class SeenCoordsFinder {
	private static final AtomicBoolean BUSY = new AtomicBoolean(false);

	private SeenCoordsFinder() {
	}

	static void run(Minecraft minecraft, String hostAndPort) {
		if (!BUSY.compareAndSet(false, true)) {
			chat(minecraft, "Seen coordinates are already being checked");
			return;
		}
		ServerDatabase.load(false, (downloaded, total) -> {})
			.thenCompose(ignored -> ServerDatabase.historicalPlayers(hostAndPort))
			.whenComplete((names, throwable) -> {
				if (throwable != null) {
					chat(minecraft, "Seen coordinates failed to load names: " + describe(throwable));
					BUSY.set(false);
				} else if (names == null) {
					chat(minecraft, "Seen coordinates: this server isn't in the database");
					BUSY.set(false);
				} else if (names.isEmpty()) {
					chat(minecraft, "Seen coordinates: no seen names for this server");
					BUSY.set(false);
				} else {
					String currentName = null;
					try {
						if (minecraft.getUser() != null) {
							currentName = minecraft.getUser().getName();
						}
					} catch (RuntimeException ignored) {
						// Fall back to checking every name if the account is unavailable.
					}
					String skipName = currentName;
					List<String> sorted = names.stream()
						.filter(name -> skipName == null || !name.equalsIgnoreCase(skipName))
						.sorted(String.CASE_INSENSITIVE_ORDER)
						.toList();
					if (sorted.isEmpty()) {
						chat(minecraft, "Seen coordinates: all seen names match your current account");
						BUSY.set(false);
						return;
					}
					chat(minecraft, String.format(Locale.ROOT,
						"Seen coordinates for %s (%,d name(s)):", hostAndPort, sorted.size()));
					ScannerRunner.findCoords(hostAndPort, sorted, event -> {
						if (!"result".equals(event.type())) {
							return;
						}
						String outcome = event.outcome();
						String message = event.message();
						if ("coords".equals(outcome)) {
							chat(minecraft, coordinateMessage(event.name(), message));
						} else if ("disconnect".equals(outcome) || "error".equals(outcome)
								|| "online".equals(outcome) || "invalid".equals(outcome)) {
							chat(minecraft, event.name() + ": "
								+ (message == null || message.isBlank() ? outcome : message));
						}
					}).whenComplete((result, error) -> {
						try {
							if (error != null) {
								McdbBrowserClient.LOGGER.error("Seen coordinates failed for {}", hostAndPort, error);
								chat(minecraft, "Seen coordinates failed: " + describe(error));
							} else if (result == null || !result.ok()) {
								chat(minecraft, "Seen coordinates failed: "
									+ (result == null ? "unknown error" : result.message()));
							} else {
								chat(minecraft, "Seen coordinates complete");
							}
						} finally {
							BUSY.set(false);
						}
					});
				}
			});
	}

	private static Component coordinateMessage(String name, String coords) {
		String commandCoords = coords == null ? "" : coords.replace(",", " ").strip().replaceAll("\\s+", " ");
		ClickEvent click = new ClickEvent.SuggestCommand("/tp @s " + commandCoords);
		return Component.literal(name + ": ")
			.withStyle(style -> style.withClickEvent(click))
			.append(Component.literal(coords).withStyle(style -> style
				.withColor(ChatFormatting.AQUA)
				.withUnderlined(true)
				.withClickEvent(click)));
	}

	private static void chat(Minecraft minecraft, String text) {
		chat(minecraft, Component.literal(text));
	}

	private static void chat(Minecraft minecraft, Component message) {
		minecraft.execute(() -> {
			if (minecraft.player != null) {
				minecraft.player.sendSystemMessage(message);
			}
		});
	}

	private static String describe(Throwable throwable) {
		Throwable cause = throwable instanceof CompletionException && throwable.getCause() != null
			? throwable.getCause() : throwable;
		return cause.getMessage() == null ? cause.getClass().getSimpleName() : cause.getMessage();
	}
}
