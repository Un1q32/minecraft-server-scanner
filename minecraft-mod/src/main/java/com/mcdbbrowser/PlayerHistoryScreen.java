package com.mcdbbrowser;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CompletionException;
import net.fabricmc.loader.api.FabricLoader;
import net.minecraft.client.gui.GuiGraphicsExtractor;
import net.minecraft.client.gui.components.Button;
import net.minecraft.client.gui.components.EditBox;
import net.minecraft.client.gui.components.ObjectSelectionList;
import net.minecraft.client.gui.screens.ConfirmScreen;
import net.minecraft.client.gui.screens.ConnectScreen;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.client.input.MouseButtonEvent;
import net.minecraft.client.multiplayer.ServerData;
import net.minecraft.client.multiplayer.resolver.ServerAddress;
import net.minecraft.network.chat.CommonComponents;
import net.minecraft.network.chat.Component;
import net.minecraft.util.FormattedCharSequence;
import org.jspecify.annotations.Nullable;

public class PlayerHistoryScreen extends Screen {
	private static final int WHITE = 0xFFFFFFFF;
	private static final int GRAY = 0xFF808080;
	private static final int GREEN = 0xFF55FF55;
	private static final int RED = 0xFFFF5555;
	private static final int MARGIN = 10;
	private static final int ROW_HEIGHT = 20;
	private static final int FILTER_Y = 22;
	private static final int OP_OPTIONS_Y = 46;
	private static final int LIST_TOP = 70;
	private static final int FOOTER_HEIGHT = 100;
	private static final int BUTTON_WIDTH = 100;
	private static final int GAP = 4;
	private static final boolean METEOR_LOADED = FabricLoader.getInstance().isModLoaded(MeteorAlts.MOD_ID);

	private final Screen parent;
	private final String hostAndPort;
	private @Nullable List<String> names;
	private boolean loading;
	private long databaseGeneration = -1;
	private @Nullable String status;
	private int statusColor = GRAY;

	private EditBox filterBox;
	private EditBox opCommandBox;
	private Button opToggleButton;
	private NameList list;
	private Button joinButton;
	private Button copyButton;
	private @Nullable Button loginButton;
	private @Nullable Button meteorButton;
	private @Nullable Button opFinderButton;
	private boolean meteorBusy;
	private boolean opFinderBusy;
	private boolean opFinderStopOnOp = true;
	private boolean opFinderFoundOnline;
	private @Nullable String opFinderOpMessage;
	private @Nullable String opFinderCommandOpName;
	private final Map<String, String> opResults = new HashMap<>();

	public PlayerHistoryScreen(Screen parent, String hostAndPort) {
		super(Component.literal("Seen names: " + hostAndPort));
		this.parent = parent;
		this.hostAndPort = hostAndPort;
	}

	@Override
	protected void init() {
		this.filterBox = new EditBox(this.font, MARGIN, FILTER_Y, this.width - 2 * MARGIN, ROW_HEIGHT, this.filterBox, Component.literal("Filter"));
		this.filterBox.setHint(Component.literal("Filter names...").withStyle(EditBox.SEARCH_HINT_STYLE));
		this.filterBox.setResponder(filter -> this.refreshList());
		this.addRenderableWidget(this.filterBox);

		McdbConfig config = McdbConfig.get();
		this.opFinderStopOnOp = !Boolean.FALSE.equals(config.opFinderStopOnOp());
		int toggleWidth = Math.min(160, Math.max(100, this.width / 4));
		this.opToggleButton = this.addRenderableWidget(Button.builder(this.opToggleLabel(), button -> this.toggleOpFinderStop())
			.bounds(MARGIN, OP_OPTIONS_Y, toggleWidth, ROW_HEIGHT).build());
		int commandX = MARGIN + toggleWidth + GAP;
		int commandWidth = Math.max(80, this.width - MARGIN - commandX);
		this.opCommandBox = new EditBox(this.font, commandX, OP_OPTIONS_Y, commandWidth, ROW_HEIGHT, Component.literal("Op commands"));
		this.opCommandBox.setMaxLength(1024);
		this.opCommandBox.setHint(Component.literal("Commands on first OP (separate with ;)").withStyle(EditBox.SEARCH_HINT_STYLE));
		this.opCommandBox.setValue(config.opFinderCommands());
		this.addRenderableWidget(this.opCommandBox);

		this.list = this.addRenderableWidget(new NameList(this.width, this.height - FOOTER_HEIGHT - LIST_TOP, LIST_TOP));
		this.refreshList();

		int buttonCount = METEOR_LOADED ? 6 : 4;
		int footerY = this.height - 28;
		int buttonWidth = Math.max(70,
			Math.min(BUTTON_WIDTH, (this.width - 2 * MARGIN - (buttonCount - 1) * GAP) / buttonCount));
		int footerX = (this.width - (buttonCount * buttonWidth + (buttonCount - 1) * GAP)) / 2;
		int step = buttonWidth + GAP;
		int x = footerX;
		if (METEOR_LOADED) {
			this.loginButton = this.addRenderableWidget(Button.builder(Component.literal("Login as Name"), button -> this.loginSelected())
				.bounds(x, footerY, buttonWidth, ROW_HEIGHT).build());
			x += step;
		}
		this.joinButton = this.addRenderableWidget(Button.builder(Component.literal("Join Server"), button -> this.joinServer())
			.bounds(x, footerY, buttonWidth, ROW_HEIGHT).build());
		x += step;
		this.copyButton = this.addRenderableWidget(Button.builder(Component.literal("Copy Name"), button -> this.copySelected())
			.bounds(x, footerY, buttonWidth, ROW_HEIGHT).build());
		x += step;
		this.opFinderButton = this.addRenderableWidget(Button.builder(Component.literal("Op Finder"), button -> this.runOpFinder())
			.bounds(x, footerY, buttonWidth, ROW_HEIGHT).build());
		x += step;
		if (METEOR_LOADED) {
			this.meteorButton = this.addRenderableWidget(Button.builder(Component.literal("Add All as Alts"), button -> this.confirmAddToMeteor())
				.bounds(x, footerY, buttonWidth, ROW_HEIGHT).build());
			x += step;
		}
		this.addRenderableWidget(Button.builder(CommonComponents.GUI_BACK, button -> this.onClose())
			.bounds(x, footerY, buttonWidth, ROW_HEIGHT).build());

		this.setInitialFocus(this.filterBox);
		if (this.names == null && !this.loading) {
			this.load();
		}
	}

	private void load() {
		this.loading = true;
		this.showStatus("Loading...", GRAY);
		long databaseGeneration = ServerDatabase.updateGeneration();
		ServerDatabase.load(false, (downloaded, total) -> {})
			.thenCompose(ignored -> ServerDatabase.historicalPlayers(this.hostAndPort))
			.whenComplete((names, throwable) -> this.minecraft.execute(() -> {
				this.loading = false;
				if (throwable != null) {
					McdbBrowserClient.LOGGER.error("Failed to load player history for {}", this.hostAndPort, throwable);
					Throwable cause = throwable instanceof CompletionException && throwable.getCause() != null ? throwable.getCause() : throwable;
					this.showStatus("Failed to load: " + cause.getMessage(), RED);
				} else if (names == null) {
					this.showStatus("This server isn't in the database", GRAY);
				} else {
					this.names = names.stream().sorted(String.CASE_INSENSITIVE_ORDER).toList();
					this.databaseGeneration = databaseGeneration;
					this.status = null;
					this.refreshList();
				}
			}));
	}

	private void refreshList() {
		if (this.names == null) {
			return;
		}

		String filter = this.filterBox.getValue().strip().toLowerCase(Locale.ROOT);
		this.list.setNames(filter.isEmpty() ? this.names : this.names.stream().filter(name -> name.toLowerCase(Locale.ROOT).contains(filter)).toList());
	}

	private void copySelected() {
		NameList.Entry entry = this.list.getSelected();
		if (entry != null) {
			this.minecraft.keyboardHandler.setClipboard(entry.name);
			this.showStatus("Copied " + entry.name, GREEN);
		}
	}

	private boolean canJoin() {
		return this.minecraft.level == null;
	}

	private void joinServer() {
		if (!this.canJoin()) {
			return;
		}
		ServerData data = new ServerData(this.hostAndPort, this.hostAndPort, ServerData.Type.OTHER);
		ConnectScreen.startConnecting(this, this.minecraft, ServerAddress.parseString(this.hostAndPort), data, false, null);
	}

	private List<String> shownNames() {
		return this.list.children().stream().map(entry -> entry.name).toList();
	}

	private void confirmAddToMeteor() {
		List<String> names = this.shownNames();
		Component title = Component.literal(String.format(Locale.ROOT, "Add %,d players to Meteor alts?", names.size()));
		Component message = Component.literal("Each name is added as a cracked account. Names that aren't valid Java usernames are skipped.");
		this.minecraft.gui.setScreen(new ConfirmScreen(confirmed -> {
			this.minecraft.gui.setScreen(this);
			if (confirmed) {
				this.addToMeteor(names);
			}
		}, title, message));
	}

	private void loginSelected() {
		NameList.Entry entry = this.list.getSelected();
		if (entry == null) {
			return;
		}
		String name = entry.name;
		this.meteorBusy = true;
		this.showStatus("Signing in as " + name + "...", GRAY);
		MeteorAlts.loginCracked(name).whenComplete((result, throwable) -> this.minecraft.execute(() -> {
			this.meteorBusy = false;
			if (throwable != null) {
				McdbBrowserClient.LOGGER.error("Failed to sign in to Meteor as {}", name, throwable);
				this.showStatus("Could not sign in as " + name + ": " + throwable.getMessage(), RED);
			} else if (result == null || !result.loggedIn()) {
				String error = result == null || result.error() == null ? "unknown error" : result.error();
				this.showStatus("Could not sign in as " + name + ": " + error, RED);
			} else {
				String suffix = this.minecraft.level == null ? "" : " (applies to the next server you join)";
				this.showStatus("Signed in as " + result.name() + " with a cracked account" + suffix, GREEN);
			}
		}));
	}

	private void addToMeteor(List<String> names) {
		this.meteorBusy = true;
		this.showStatus("Adding to Meteor alts...", GRAY);
		MeteorAlts.addCracked(names).whenComplete((result, throwable) -> this.minecraft.execute(() -> {
			this.meteorBusy = false;
			if (throwable != null) {
				McdbBrowserClient.LOGGER.error("Failed to add Meteor alts", throwable);
				this.showStatus("Failed to add Meteor alts: " + throwable.getMessage(), RED);
			} else {
				this.showStatus(String.format(Locale.ROOT, "Added %,d Meteor alts (%,d already there, %,d invalid names skipped)",
					result.added(), result.alreadyPresent(), result.invalid()), GREEN);
			}
		}));
	}

	private Component opToggleLabel() {
		return Component.literal("Stop at first OP: " + (this.opFinderStopOnOp ? "ON" : "OFF"));
	}

	private void toggleOpFinderStop() {
		this.opFinderStopOnOp = !this.opFinderStopOnOp;
		if (this.opToggleButton != null) {
			this.opToggleButton.setMessage(this.opToggleLabel());
		}
		McdbConfig.set(McdbConfig.get().withOpFinderStopOnOp(this.opFinderStopOnOp));
	}

	private List<String> opFinderCommands() {
		List<String> commands = new ArrayList<>();
		if (this.opCommandBox == null) {
			return commands;
		}
		for (String part : this.opCommandBox.getValue().split("[;\\r\\n]+")) {
			String command = part.strip();
			if (!command.isEmpty()) {
				commands.add(command);
			}
		}
		return commands;
	}

	private void runOpFinder() {
		if (this.opFinderBusy || this.meteorBusy || this.names == null || this.names.isEmpty()) {
			return;
		}
		String rawCommands = this.opCommandBox == null ? "" : this.opCommandBox.getValue();
		McdbConfig.set(McdbConfig.get().withOpFinderCommands(rawCommands));
		List<String> commands = this.opFinderCommands();
		boolean stopOnOp = this.opFinderStopOnOp;
		List<String> names = List.copyOf(this.names);
		this.opFinderBusy = true;
		this.opResults.clear();
		this.opFinderOpMessage = null;
		this.opFinderCommandOpName = null;
		this.opFinderFoundOnline = false;
		this.showStatus("Op Finder: starting...", GRAY);
		ScannerRunner.findOps(this.hostAndPort, names, stopOnOp, commands, event -> this.minecraft.execute(() -> {
			if ("result".equals(event.type())) {
				if ("online".equals(event.outcome())) {
					this.opFinderFoundOnline = true;
				}
				this.opResults.put(event.name(), event.outcome());
				if ("op".equals(event.outcome()) && !commands.isEmpty()
						&& event.message() != null
						&& (event.message().contains("; ran ") || event.message().contains("command error"))) {
					this.opFinderOpMessage = event.message();
					this.opFinderCommandOpName = event.name();
				}
				this.showStatus(String.format(Locale.ROOT, "Op Finder: checked %d / %d",
					this.opResults.size(), names.size()), GRAY);
			} else if ("status".equals(event.type())) {
				this.showStatus("Op Finder: " + event.message(), GRAY);
			}
		})).whenComplete((result, throwable) -> this.minecraft.execute(() -> {
			this.opFinderBusy = false;
			if (this.opFinderFoundOnline) {
				this.markServerOnlineMode();
			}
			if (throwable != null) {
				McdbBrowserClient.LOGGER.error("Op Finder failed for {}", this.hostAndPort, throwable);
				Throwable cause = throwable instanceof CompletionException && throwable.getCause() != null ? throwable.getCause() : throwable;
				this.showOpFinderFailure(cause.getMessage() == null ? cause.getClass().getSimpleName() : cause.getMessage());
			} else if (result == null || !result.ok()) {
				String message = result == null ? "unknown error" : result.message();
				if (this.opFinderFoundOnline) {
					message += " (marked online-mode in DB)";
				}
				this.showOpFinderFailure(message);
			} else {
				long ops = this.opResults.values().stream().filter("op"::equals).count();
				long notOps = this.opResults.values().stream().filter("no_op"::equals).count();
				String opName = this.opResults.entrySet().stream()
					.filter(entry -> "op".equals(entry.getValue()))
					.map(Map.Entry::getKey)
					.findFirst().orElse(null);
				if (this.opFinderCommandOpName != null && this.opFinderOpMessage != null) {
					int color = this.opFinderOpMessage.contains("command error") ? RED : GREEN;
					this.showStatus("OP " + this.opFinderCommandOpName + ": " + this.opFinderOpMessage, color);
				} else if (opName != null && stopOnOp && this.opResults.size() < names.size()) {
					this.showStatus("Op Finder stopped: " + opName + " is OP", GREEN);
				} else {
					this.showStatus(String.format(Locale.ROOT, "Op Finder complete: %,d OP, %,d not OP", ops, notOps), GREEN);
				}
			}
		}));
	}

	private void markServerOnlineMode() {
		if (this.parent instanceof ServerBrowserScreen browser) {
			browser.applyCracked(this.hostAndPort, false);
		} else {
			ServerDatabase.setCracked(this.hostAndPort, false);
		}
		ScannerRunner.setCracked(this.hostAndPort, "No", line -> {}).whenComplete((result, error) -> {
			if (error != null) {
				McdbBrowserClient.LOGGER.warn("Could not publish the online-mode verdict for {}", this.hostAndPort, error);
			} else if (result == null || !result.ok()) {
				McdbBrowserClient.LOGGER.warn("Could not publish the online-mode verdict for {}: {}",
					this.hostAndPort, result == null ? "no result" : result.message());
			}
		});
	}

	private int colorFor(String name) {
		String outcome = this.opResults.get(name);
		if ("op".equals(outcome)) {
			return GREEN;
		}
		if ("no_op".equals(outcome)) {
			return RED;
		}
		return WHITE;
	}

	private void showStatus(String text, int color) {
		this.status = text == null ? "" : text.replace('\r', ' ').replace('\n', ' ').strip();
		this.statusColor = color;
	}

	private void showOpFinderFailure(String message) {
		String full = "Op Finder failed: " + message;
		this.showStatus(full, RED);
		int width = Math.max(80, this.width - 2 * MARGIN);
		List<FormattedCharSequence> lines = this.font.split(Component.literal(full), width);
		int statusTop = this.height - FOOTER_HEIGHT + 8;
		int lineHeight = this.font.lineHeight + 2;
		int maxLines = Math.max(1, (this.height - 28 - 6 - statusTop) / lineHeight);
		if (message.length() > 120 || lines.size() > maxLines) {
			this.minecraft.gui.setScreen(new InfoPopupScreen(
				this, Component.literal("Op Finder Failed"), Component.literal(message)));
		}
	}

	@Override
	public void tick() {
		if (!this.loading && !this.meteorBusy && !this.opFinderBusy
				&& this.names != null
				&& this.databaseGeneration != ServerDatabase.updateGeneration()) {
			this.load();
		}
		boolean hasSelection = this.list.getSelected() != null;
		boolean busy = this.meteorBusy || this.opFinderBusy;
		this.joinButton.active = !busy && this.canJoin();
		this.copyButton.active = hasSelection;
		if (this.loginButton != null) {
			this.loginButton.active = !busy && hasSelection;
		}
		if (this.meteorButton != null) {
			this.meteorButton.active = !busy && !this.list.children().isEmpty();
		}
		if (this.opFinderButton != null) {
			this.opFinderButton.active = !busy && this.names != null && !this.names.isEmpty();
		}
		if (this.opToggleButton != null) {
			this.opToggleButton.active = !this.opFinderBusy;
		}
	}

	public void extractRenderState(GuiGraphicsExtractor graphics) {
		RenderCompat.superCall(this, PlayerHistoryScreen.class, "extractRenderState",
			new Class<?>[]{GuiGraphicsExtractor.class}, graphics);
		renderContent(graphics);
	}

	public void extractRenderState(GuiGraphicsExtractor graphics, int mouseX, int mouseY, float a) {
		RenderCompat.superCall(this, PlayerHistoryScreen.class, "extractRenderState",
			new Class<?>[]{GuiGraphicsExtractor.class, int.class, int.class, float.class},
			graphics, mouseX, mouseY, a);
		renderContent(graphics);
	}

	private void renderContent(GuiGraphicsExtractor graphics) {
		graphics.centeredText(this.font, this.title, this.width / 2, 8, WHITE);

		int statusY = this.height - FOOTER_HEIGHT + 8;
		if (this.status != null) {
			int width = Math.max(60, this.width - 2 * MARGIN);
			int lineHeight = this.font.lineHeight + 2;
			int maxLines = Math.max(1, (this.height - 28 - 6 - statusY) / lineHeight);
			List<FormattedCharSequence> lines = this.font.split(Component.literal(this.status), width);
			int shown = Math.min(lines.size(), maxLines);
			for (int i = 0; i < shown; i++) {
				graphics.centeredText(this.font, lines.get(i), this.width / 2,
					statusY + i * lineHeight, this.statusColor);
			}
		} else if (this.names != null) {
			String count = this.names.isEmpty()
				? "No players have been seen on this server"
				: String.format(Locale.ROOT, "%,d of %,d players seen on this server", this.list.children().size(), this.names.size());
			graphics.centeredText(this.font, count, this.width / 2, statusY, GRAY);
		}
	}

	@Override
	public void onClose() {
		if (this.opCommandBox != null) {
			McdbConfig.set(McdbConfig.get().withOpFinderCommands(this.opCommandBox.getValue()));
		}
		this.minecraft.gui.setScreen(this.parent);
	}

	private class NameList extends ObjectSelectionList<NameList.Entry> {
		private static final int ENTRY_HEIGHT = 12;
		private static final int ROW_WIDTH = 400;

		NameList(int width, int height, int y) {
			super(PlayerHistoryScreen.this.minecraft, width, height, y, ENTRY_HEIGHT);
		}

		void setNames(List<String> names) {
			this.replaceEntries(names.stream().map(Entry::new).toList());
			this.setScrollAmount(0);
		}

		@Override
		public int getRowWidth() {
			return Math.min(ROW_WIDTH, this.width - 4 * MARGIN);
		}

		class Entry extends ObjectSelectionList.Entry<Entry> {
			final String name;

			Entry(String name) {
				this.name = name;
			}

			public void extractContent(GuiGraphicsExtractor graphics, boolean hovered) {
				extractContent(graphics, RenderCompat.mouseX(graphics),
					RenderCompat.mouseY(graphics), hovered,
					RenderCompat.partialTicks(graphics));
			}

			public void extractContent(GuiGraphicsExtractor graphics, int mouseX, int mouseY, boolean hovered, float a) {
				graphics.text(PlayerHistoryScreen.this.font, this.name, this.getContentX(), this.getContentY(),
					PlayerHistoryScreen.this.colorFor(this.name));
			}

			@Override
			public boolean mouseClicked(MouseButtonEvent event, boolean doubleClick) {
				if (doubleClick) {
					PlayerHistoryScreen.this.minecraft.keyboardHandler.setClipboard(this.name);
					PlayerHistoryScreen.this.showStatus("Copied " + this.name, GREEN);
				}
				return super.mouseClicked(event, doubleClick);
			}

			@Override
			public Component getNarration() {
				return Component.literal(this.name);
			}
		}
	}
}
