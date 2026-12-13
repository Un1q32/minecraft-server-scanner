package com.mcdbbrowser;

import java.util.Locale;
import java.util.concurrent.CompletionException;
import net.minecraft.client.gui.GuiGraphicsExtractor;
import net.minecraft.client.gui.components.Button;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.client.input.MouseButtonEvent;
import net.minecraft.network.chat.CommonComponents;
import net.minecraft.network.chat.Component;
import org.jspecify.annotations.Nullable;

/** Full-screen sighting and player-activity charts for one server. */
public class ActivityScreen extends Screen {
	private static final int WHITE = 0xFFFFFFFF;
	private static final int GRAY = 0xFF808080;
	private static final int RED = 0xFFFF5555;
	private static final int MARGIN = 10;
	private static final int GAP = 4;
	private static final int FOOTER_HEIGHT = 50;

	private final Screen parent;
	private final String hostAndPort;
	private ServerDatabase.@Nullable ServerActivity activity;
	private boolean loading;
	private @Nullable String status;
	private int statusColor = GRAY;
	private @Nullable Button reloadButton;
	private final ChartView chartView = new ChartView();

	public ActivityScreen(Screen parent, String hostAndPort) {
		super(Component.literal("Activity: " + hostAndPort));
		this.parent = parent;
		this.hostAndPort = hostAndPort;
	}

	@Override
	protected void init() {
		int width = 100;
		int total = 2 * width + GAP;
		int x = (this.width - total) / 2;
		int y = this.height - 28;
		this.reloadButton = this.addRenderableWidget(Button.builder(
			Component.literal("Reload"), button -> this.load())
			.bounds(x, y, width, 20).build());
		this.addRenderableWidget(Button.builder(CommonComponents.GUI_BACK, button -> this.onClose())
			.bounds(x + width + GAP, y, width, 20).build());
		this.load();
	}

	private void load() {
		this.loading = true;
		this.activity = null;
		this.status = "Loading activity...";
		this.statusColor = GRAY;
		ServerDatabase.load(false, (downloaded, total) -> {
		}).thenCompose(ignored -> ServerDatabase.activity(this.hostAndPort))
			.whenComplete((loaded, throwable) -> this.minecraft.execute(() -> {
				this.loading = false;
				if (throwable != null) {
					Throwable cause = throwable instanceof CompletionException && throwable.getCause() != null
						? throwable.getCause() : throwable;
					McdbBrowserClient.LOGGER.error("Failed to load activity for {}", this.hostAndPort, cause);
					this.status = "Could not load activity: " + (cause.getMessage() == null
						? cause.getClass().getSimpleName() : cause.getMessage());
					this.statusColor = RED;
				} else {
					this.activity = loaded;
					this.status = null;
					this.chartView.reset(ActivityCharts.fullRange(loaded.points(), loaded.players()));
				}
			}));
	}

	@Override
	public void tick() {
		if (this.reloadButton != null) {
			this.reloadButton.active = !this.loading;
		}
	}

	public void extractRenderState(GuiGraphicsExtractor graphics) {
		RenderCompat.superCall(this, ActivityScreen.class, "extractRenderState",
			new Class<?>[]{GuiGraphicsExtractor.class}, graphics);
		renderContent(graphics);
	}

	public void extractRenderState(GuiGraphicsExtractor graphics, int mouseX, int mouseY, float a) {
		RenderCompat.superCall(this, ActivityScreen.class, "extractRenderState",
			new Class<?>[]{GuiGraphicsExtractor.class, int.class, int.class, float.class},
			graphics, mouseX, mouseY, a);
		renderContent(graphics);
	}

	private void renderContent(GuiGraphicsExtractor graphics) {
		graphics.centeredText(this.font, this.title, this.width / 2, 8, WHITE);

		int top = 30;
		int bottom = this.height - FOOTER_HEIGHT;
		if (this.loading) {
			ActivityCharts.drawMessage(graphics, this.font, MARGIN, top, this.width - 2 * MARGIN,
				Math.max(20, bottom - top), this.status == null ? "Loading activity..." : this.status, GRAY);
			return;
		}
		if (this.activity == null) {
			ActivityCharts.drawMessage(graphics, this.font, MARGIN, top, this.width - 2 * MARGIN,
				Math.max(20, bottom - top), this.status == null ? "No activity" : this.status, this.statusColor);
			return;
		}
		graphics.enableScissor(MARGIN, top, this.width - MARGIN, bottom);
		try {
			ActivityCharts.drawAll(graphics, this.font, MARGIN, top, this.width - 2 * MARGIN,
				Math.max(20, bottom - top), this.activity,
				this.chartView.start(), this.chartView.end());
		} finally {
			graphics.disableScissor();
		}

		int statusY = this.height - FOOTER_HEIGHT + 10;
		String text = String.format(Locale.ROOT, "%,d sightings • %,d players seen",
			this.activity.points().size(), this.activity.players().size());
		graphics.centeredText(this.font, text, this.width / 2, statusY, GRAY);
	}

	private boolean overChart(double x, double y) {
		return x >= MARGIN && x < this.width - MARGIN
			&& y >= 30 && y < this.height - FOOTER_HEIGHT;
	}

	private int plotLeft() {
		return ActivityCharts.plotLeft(MARGIN);
	}

	private int plotRight() {
		return ActivityCharts.plotRight(MARGIN, this.width - 2 * MARGIN);
	}

	@Override
	public boolean mouseScrolled(double x, double y, double scrollX, double scrollY) {
		if (super.mouseScrolled(x, y, scrollX, scrollY)) {
			return true;
		}
		if (this.activity != null && this.overChart(x, y)) {
			int left = this.plotLeft();
			int right = this.plotRight();
			if (x >= left && x <= right && this.chartView.scroll(x, scrollY, left, right)) {
				return true;
			}
		}
		return false;
	}

	@Override
	public boolean mouseClicked(MouseButtonEvent event, boolean doubleClick) {
		if (super.mouseClicked(event, doubleClick)) {
			return true;
		}
		if (this.activity != null && this.overChart(event.x(), event.y())) {
			int left = this.plotLeft();
			int right = this.plotRight();
			if (doubleClick) {
				this.chartView.reset(ActivityCharts.fullRange(this.activity.points(), this.activity.players()));
				return true;
			}
			if ((event.button() == 0 || event.button() == 1) && event.x() >= left && event.x() <= right) {
				this.chartView.press(event.x());
			}
			return true;
		}
		return false;
	}

	@Override
	public boolean mouseDragged(MouseButtonEvent event, double dragX, double dragY) {
		if (this.chartView.isDragging()) {
			this.chartView.drag(event.x(), this.plotLeft(), this.plotRight());
			return true;
		}
		return super.mouseDragged(event, dragX, dragY);
	}

	@Override
	public boolean mouseReleased(MouseButtonEvent event) {
		if (this.chartView.isDragging()) {
			this.chartView.release();
			return true;
		}
		return super.mouseReleased(event);
	}

	@Override
	public void onClose() {
		this.minecraft.gui.setScreen(this.parent);
	}
}
