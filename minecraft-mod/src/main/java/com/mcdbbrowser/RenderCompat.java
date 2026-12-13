package com.mcdbbrowser;

import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import net.minecraft.client.gui.GuiGraphicsExtractor;
import net.minecraft.client.gui.components.AbstractWidget;

/**
 * Small cross-version bridge for the 26.4 GUI API.
 *
 * 26.2/26.3 call extract* methods with mouseX/mouseY/partialTicks arguments;
 * 26.4 removed those arguments and exposes them on GuiGraphicsExtractor.
 * Each screen keeps the old 4/5-argument form for 26.2/26.3 and adds the new
 * shorter form that forwards using these helpers.
 */
final class RenderCompat {
	private RenderCompat() {
	}

	private static Object call(GuiGraphicsExtractor graphics, String name) {
		try {
			Method method = graphics.getClass().getMethod(name);
			return method.invoke(graphics);
		} catch (Exception ignored) {
			return null;
		}
	}

	static int mouseX(GuiGraphicsExtractor graphics) {
		Object value = call(graphics, "mouseX");
		return value instanceof Number number ? number.intValue() : 0;
	}

	static int mouseY(GuiGraphicsExtractor graphics) {
		Object value = call(graphics, "mouseY");
		return value instanceof Number number ? number.intValue() : 0;
	}

	static float partialTicks(GuiGraphicsExtractor graphics) {
		Object value = call(graphics, "partialTicks");
		return value instanceof Number number ? number.floatValue() : 0.0f;
	}

	/** 26.4 made AbstractWidget.visible protected; 26.3 has a public field. */
	static void setVisible(AbstractWidget widget, boolean visible) {
		if (widget == null) {
			return;
		}
		try {
			Method method = widget.getClass().getMethod("setVisible", boolean.class);
			method.invoke(widget, visible);
			return;
		} catch (Exception ignored) {
			// 26.2/26.3: fall through to the field.
		}
		try {
			Field field = AbstractWidget.class.getDeclaredField("visible");
			field.setAccessible(true);
			field.setBoolean(widget, visible);
		} catch (Exception ignored) {
			// Best effort; the widget just keeps its previous visibility.
		}
	}

	/** Invoke the nearest superclass implementation without linking to it. */
	static void superCall(Object target, Class<?> caller, String name,
	                      Class<?>[] parameterTypes, Object... args) {
		superCallIfPresent(target, caller, name, parameterTypes, args);
	}

	/** Like superCall, but reports whether a matching method was found. */
	static boolean superCallIfPresent(Object target, Class<?> caller, String name,
	                                  Class<?>[] parameterTypes, Object... args) {
		Class<?> type = caller.getSuperclass();
		MethodType methodType = MethodType.methodType(void.class, parameterTypes);
		Object[] fullArgs = new Object[args.length + 1];
		fullArgs[0] = target;
		System.arraycopy(args, 0, fullArgs, 1, args.length);
		while (type != null) {
			try {
				MethodHandles.Lookup lookup = MethodHandles.privateLookupIn(
					caller, MethodHandles.lookup());
				MethodHandle handle = lookup.findSpecial(
					type, name, methodType, caller);
				handle.invokeWithArguments(fullArgs);
				return true;
			} catch (NoSuchMethodException | IllegalAccessException
			         | SecurityException ignored) {
				type = type.getSuperclass();
			} catch (Throwable ignored) {
				return false;
			}
		}
		return false;
	}

	/** AbstractScrollArea.extractScrollbar lost its mouse args in 26.4. */
	static void extractScrollbar(Object target, GuiGraphicsExtractor graphics,
	                             int mouseX, int mouseY) {
		if (superCallIfPresent(target, target.getClass(), "extractScrollbar",
				new Class<?>[]{GuiGraphicsExtractor.class, int.class, int.class},
				graphics, mouseX, mouseY)) {
			return;
		}
		superCallIfPresent(target, target.getClass(), "extractScrollbar",
			new Class<?>[]{GuiGraphicsExtractor.class}, graphics);
	}
}
