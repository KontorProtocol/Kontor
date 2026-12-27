"use components";
const $cm$RESOURCE_TABLE_FLAG = 1 << 30;
function $cm$checkedEntryValue(context, table, handle, scope) {
	const value = table[handle * 2 + 1];
	if (value === void 0 || (scope & 0x40000000) !== 0) {
		const owner = table._resourcePeers?.find((peer) => peer[handle * 2 + 1] !== void 0 && (peer[handle * 2] & 0x40000000) === 0);
		if (owner) throw new context.RuntimeError(`handle index ${handle} used with the wrong type, expected ${table._resourceKind} but found a different ${owner._resourceKind}`);
		throw new context.RuntimeError(`unknown handle index ${handle >>> 0}`);
	}
	return value;
}
function $cm$promiseWithResolvers() {
	if (Promise.withResolvers) return Promise.withResolvers();
	let resolve;
	let reject;
	return {
		promise: new Promise((res, rej) => {
			resolve = res;
			reject = rej;
		}),
		resolve,
		reject
	};
}
function $cm$withConstructorStatics(constructor, statics) {
	Object.defineProperties(constructor, statics);
	return constructor;
}
function $cm$onNextMacrotask(callback) {
	if (typeof MessageChannel === "function") {
		const channel = new MessageChannel();
		let cancelled = false;
		channel.port1.onmessage = () => {
			channel.port1.close();
			if (!cancelled) callback();
		};
		channel.port2.postMessage(null);
		return () => {
			cancelled = true;
			channel.port1.close();
		};
	}
	const handle = setTimeout(callback, 0);
	return () => clearTimeout(handle);
}
const $cm$reportTrap = (context, err) => {
	const { storeTrap, RuntimeError } = context;
	if (storeTrap.onTrap === null || storeTrap.stopped) return;
	if (!(err instanceof RuntimeError) || storeTrap.trapsReported.has(err)) return;
	storeTrap.trapsReported.add(err);
	const trap = $cm$normalizeCoreTrap(context.normalization, err);
	try {
		storeTrap.onTrap(trap);
	} catch (e) {
		queueMicrotask(() => {
			throw e;
		});
	}
};
function $cm$isIdle(context) {
	if (context.storeTrap.error !== null) return true;
	for (const [componentIdx, metas] of context.tasks) if (componentIdx !== -1 && metas.length > 0) return false;
	return true;
}
const $cm$checkIdle = (context) => {
	context.checkCalls?.();
	const { idleWaiters } = context.storeAsyncState;
	if (idleWaiters.size === 0 || !$cm$isIdle(context)) return;
	const waiters = [...idleWaiters];
	idleWaiters.clear();
	for (const resolve of waiters) resolve();
};
const $cm$whenIdle = (context) => {
	if ($cm$isIdle(context)) return Promise.resolve();
	return new Promise((resolve) => {
		context.storeAsyncState.idleWaiters.add(resolve);
	});
};
const $cm$stopInstance = (context) => {
	const { storeTrap, storeAsyncState, asyncState, symbolDispose } = context;
	if (storeTrap.stopped) return;
	storeTrap.stopped = true;
	const err = new context.RuntimeError("component instance has been stopped");
	storeTrap.error ??= err;
	clearTimeout(storeAsyncState.deadlockCheck);
	storeAsyncState.deadlockCheck = null;
	for (const state of asyncState.values()) state.markTrapped(err);
	for (const reject of storeTrap.stopWaiters) reject(err);
	storeTrap.stopWaiters.clear();
	const pending = [...context.tasks.values()].flat().map((meta) => meta.task);
	for (const task of pending) task.stop(err);
	for (const state of asyncState.values()) state.stop();
	const errors = [];
	for (const channels of context.channels) for (let i = 2, data = channels.data(); i < data.length; i += 2) {
		const channel = data[i];
		if (channel === void 0 || channel === context.RepTable.FREE) continue;
		try {
			channel.onInstanceStop?.();
		} catch (e) {
			errors.push(e);
		}
	}
	const resources = new Set();
	for (const { handles, captures } of storeTrap.resourceTables) for (let i = 2; i < handles.length; i += 2) {
		if ((handles[i] & $cm$tableFlag) !== 0 || !(handles[i + 1] >= $cm$tableOwn)) continue;
		const resource = captures.get(handles[i + 1] - $cm$tableOwn);
		if (resource !== void 0) resources.add(resource);
	}
	for (const { captures } of storeTrap.resourceTables) captures.clear();
	storeTrap.resourceTables.length = 0;
	for (const resource of resources) {
		if (storeTrap.disposed.has(resource)) continue;
		try {
			resource[symbolDispose]?.();
		} catch (error) {
			errors.push(error);
		}
	}
	if (errors.length) throw new AggregateError(errors, "failed to dispose stopped instance resources");
};
const $cm$initializeStoreTrap = (onTrap = null) => ({
	error: null,
	stopped: false,
	resourceTables: [],
	stopWaiters: new Set(),
	disposed: new WeakSet(),
	onTrap,
	trapsReported: new WeakSet()
});
const $cm$initializeCoreTrapMessages = (messages) => new Map(Object.entries(messages));
function $cm$normalizeCoreTrap(context, err) {
	const { RuntimeError, messages: trapMessages } = context;
	if (!(err instanceof RuntimeError)) return err;
	const message = trapMessages.get(err.message);
	if (message !== void 0) err.message = message;
	return err;
}
function $cm$describeTask(task) {
	return {
		taskID: task.id(),
		componentIdx: task.componentIdx(),
		state: task.taskState(),
		rootTaskID: task.getRootTask().id()
	};
}
function $cm$attachDeadlockDetail(err, pendingHostOperations, suspendedTasks, exitedTasks, unresolvedRoots) {
	err.deadlockDetail = {
		pendingHostOperations,
		suspendedTasks: [...suspendedTasks].map($cm$describeTask),
		exitedTasks: [...exitedTasks].map($cm$describeTask),
		unresolvedRootTaskIDs: [...unresolvedRoots].map((root) => root.id())
	};
}
function $cm$checkForDeadlock(context) {
	const { storeAsyncState, storeTrap, asyncState } = context;
	if (storeAsyncState.deadlockCheck !== null || storeTrap.error !== null) return;
	storeAsyncState.deadlockCheck = setTimeout(() => {
		storeAsyncState.deadlockCheck = null;
		if (storeTrap.error !== null) return;
		if ($cm$currentSyncCall(storeAsyncState) !== void 0) {
			$cm$checkSyncCallBlocked(context);
			return;
		}
		if (storeAsyncState.pendingHostOperations > 0) return;
		for (const state of asyncState.values()) if (state.hasPendingSchedulerWork()) {
			state.runTickLoop();
			return;
		}
		$cm$trapBlockedStore(context, void 0);
	}, 0);
}
function $cm$currentSyncCall(storeAsyncState) {
	const call = storeAsyncState.syncCalls.at(-1);
	if (call === void 0 || call.task.isResolvedState() || call.task.isRejected()) return;
	return call;
}
function $cm$checkSyncCallBlocked(context) {
	const { storeAsyncState, storeTrap, asyncState } = context;
	if (storeTrap.error !== null || storeTrap.stopped) return false;
	const call = $cm$currentSyncCall(storeAsyncState);
	if (call === void 0) return false;
	const hostOperations = storeAsyncState.hostOperationsByComponent;
	if (hostOperations?.has(call.componentIdx) || hostOperations?.has(-1)) return false;
	for (const state of asyncState.values()) {
		if (state.componentIdx() === call.componentIdx && state.hasSyncCallCandidate()) return false;
		if (state.hasRunningStackWithin(call)) return false;
	}
	$cm$trapBlockedStore(context, call);
	return true;
}
function $cm$trapBlockedStore(context, syncCall) {
	const { RuntimeError, storeAsyncState, storeTrap, asyncState } = context;
	const suspendedTasks = new Set();
	for (const state of asyncState.values()) for (const meta of state.suspendedTaskMetas()) suspendedTasks.add(meta.task);
	const unresolvedRoots = new Set();
	for (const task of suspendedTasks) {
		const root = task.getRootTask();
		if (!root.isResolvedState()) unresolvedRoots.add(root);
	}
	const exitedTasks = new Set();
	for (const state of asyncState.values()) for (const task of state.unresolvedExitedTasks()) {
		exitedTasks.add(task);
		unresolvedRoots.add(task.getRootTask());
	}
	if (syncCall !== void 0) unresolvedRoots.add(syncCall.task.getRootTask());
	if (unresolvedRoots.size === 0) return;
	const err = new RuntimeError(syncCall === void 0 ? "wasm trap: deadlock detected: event loop cannot make further progress" : "cannot block a synchronous task before returning");
	$cm$attachDeadlockDetail(err, storeAsyncState.pendingHostOperations, suspendedTasks, exitedTasks, unresolvedRoots);
	storeTrap.error = err;
	for (const root of unresolvedRoots) {
		root.setErrored(err);
		root.reject(err);
	}
	for (const task of [...suspendedTasks, ...exitedTasks]) if (!task.isResolvedState() && unresolvedRoots.has(task.getRootTask())) {
		task.setErrored(err);
		task.reject(err);
	}
	for (const state of asyncState.values()) state.markTrapped(err);
	for (const state of asyncState.values()) {
		state.abandonLockWaiters();
		state.abandonEntrySlotWaiters();
	}
	for (const state of asyncState.values()) state.runTickLoop();
}
function $cm$isWithinSyncCall(task, call) {
	let current = task;
	for (;;) {
		if (current === call.task || current.componentIdx() === call.componentIdx) return true;
		const subtask = current.getParentSubtask();
		if (!subtask || subtask.isAsync) return false;
		current = subtask.getParentTask();
	}
}
function $cm$checkMayLeave(context, componentIdx) {
	const { RuntimeError, instanceFlags } = context;
	if (instanceFlags.get(componentIdx)?.value !== 1) throw new RuntimeError("cannot leave component instance");
}
function $cm$guardMayLeave(context, componentIdx, fn) {
	return function(...args) {
		$cm$checkMayLeave(context, componentIdx);
		return fn.apply(this, args);
	};
}
function $cm$recordTrap(context, componentIdx, err, convertsRangeErrors = false) {
	const { RuntimeError, registers: currentTaskMeta } = context;
	if (convertsRangeErrors && err instanceof RangeError) err = new RuntimeError("out of bounds memory access");
	if (err instanceof RuntimeError) {
		const idx = componentIdx ?? currentTaskMeta.current?.componentIdx;
		if (idx !== void 0 && idx !== null) $cm$getOrCreateAsyncState(context.lookup, idx).markTrapped(err);
	}
	return err;
}
function $cm$guardTrap(context, componentIdx, fn, convertsRangeErrors = false) {
	return function(...args) {
		try {
			return fn.apply(this, args);
		} catch (err) {
			throw $cm$recordTrap(context, componentIdx, err, convertsRangeErrors);
		}
	};
}
function $cm$getOrCreateAsyncState(context, componentIdx) {
	const { asyncState, ComponentAsyncState } = context;
	let state = asyncState.get(componentIdx);
	if (state === void 0 && !asyncState.has(componentIdx)) {
		state = new ComponentAsyncState({ componentIdx });
		asyncState.set(componentIdx, state);
	}
	return state;
}
const $cm$TICK_DONE = "done";
const $cm$TICK_RESUMED = "resumed";
const $cm$TICK_IDLE = "idle";
const $cm$IDLE_POLL_MS = 10;
function $cm$afterDelay(callback, ms) {
	const handle = setTimeout(callback, ms);
	return () => clearTimeout(handle);
}
function $cm$defineComponentAsyncState() {
	return class ComponentAsyncState {
		#$16;
		static EVENT_HANDLER_EVENTS = ["backpressure-change"];
		static TickResult = {
			DONE: $cm$TICK_DONE,
			RESUMED: $cm$TICK_RESUMED,
			IDLE: $cm$TICK_IDLE
		};
		#$15;
		#$b = false;
		#$8d;
		#$4f = null;
		#$50 = [];
		#$56 = 0;
		#$21 = null;
		#$24 = [];
		#$23 = null;
		#$4e = false;
		#$62 = 0;
		#$8b = new Map();
		#$96 = new Set();
		#$26 = null;
		#$95 = false;
		#$94 = null;
		#$3 = 0;
		#$4 = 0n;
		#$31 = [];
		#$54 = 0n;
		#$92 = null;
		#$57;
		#$51 = true;
		handles;
		subtasks;
		threads;
		constructor(context, args) {
			this.#$16 = context;
			this.#$15 = args.componentIdx;
			this.handles = new this.#$16.RepTable({
				target: `component [${this.#$15}] handles (waitable objects)`,
				space: $cm$getHandleIndexSpace(this.#$16.indexSpaces, this.#$15)
			});
			this.subtasks = new this.#$16.RepTable({ target: `component [${this.#$15}] subtasks` });
			this.threads = new this.#$16.RepTable({ target: `component [${this.#$15}] threads` });
		}
		componentIdx() {
			return this.#$15;
		}
		get mayLeave() {
			const flags = this.#$16.instanceFlags.get(this.#$15);
			return flags === void 0 ? this.#$51 : flags.value === 1;
		}
		set mayLeave(value) {
			if (typeof value !== "boolean") throw new TypeError("mayLeave must be a boolean");
			this.#$51 = value;
			const flags = this.#$16.instanceFlags.get(this.#$15);
			if (flags !== void 0) flags.value = value ? 1 : 0;
		}
		errored() {
			return this.#$26 !== null;
		}
		setErrored(err) {
			if (this.#$26) return;
			if (!err) err = Object.assign(new Error("error elswehere (see other component instance error)"), { componentIdx: this.#$15 });
			this.#$26 = err;
		}
		markTrapped(err) {
			if (!(err instanceof this.#$16.RuntimeError)) return false;
			const trap = $cm$normalizeCoreTrap(this.#$16.normalization, err);
			this.#$95 = true;
			if (this.#$94 === null) this.#$94 = trap;
			if (this.#$16.storeTrap.error === null) this.#$16.storeTrap.error = trap;
			this.#$16.reportTrap?.(trap);
			this.#$16.checkIdle?.();
			return true;
		}
		isTrapped() {
			return this.#$95;
		}
		throwIfInterrupted() {
			if (this.#$16.storeTrap.stopped) throw this.#$16.storeTrap.error;
			if (this.#$95) throw this.#$94 ?? new this.#$16.RuntimeError(this.#$16.cannotEnter);
		}
		throwIfTrapped() {
			if (this.#$16.storeTrap.stopped) throw this.#$16.storeTrap.error;
			if (this.#$95) throw new this.#$16.RuntimeError(this.#$16.cannotEnter);
		}
		callingSyncImport(val) {
			if (val === void 0) return this.#$b;
			if (typeof val !== "boolean") throw new TypeError("invalid setting for async import");
			const prev = this.#$b;
			this.#$b = val;
			if (prev === true && this.#$b === false) this.#notifySyncImportEnd();
		}
		#notifySyncImportEnd() {
			const existing = this.#$8d;
			this.#$8d = void 0;
			existing?.resolve();
		}
		async waitForSyncImportCallEnd() {
			await (this.#$8d ??= $cm$promiseWithResolvers()).promise;
		}
		setBackpressure(v) {
			this.#$3 = v;
			for (const handler of this.#$31.filter((handler) => handler.event === "backpressure-change")) handler.fn(v);
			return this.#$3;
		}
		getBackpressure() {
			return this.#$3;
		}
		incrementBackpressure() {
			const current = this.#$3;
			if (current < 0 || current > 2 ** 16) throw new Error(`invalid current backpressure value [${current}]`);
			const newValue = this.getBackpressure() + 1;
			if (newValue >= 2 ** 16) throw new this.#$16.RuntimeError("backpressure counter overflow");
			return this.setBackpressure(newValue);
		}
		decrementBackpressure() {
			const current = this.#$3;
			if (current < 0 || current > 2 ** 16) throw new Error(`invalid current backpressure value [${current}]`);
			const newValue = current - 1;
			if (newValue < 0) throw new this.#$16.RuntimeError("backpressure counter underflow");
			return this.setBackpressure(newValue);
		}
		hasBackpressure() {
			return this.#$3 > 0;
		}
		waitForBackpressure() {
			if (!this.hasBackpressure()) return Promise.resolve(null);
			this.addBackpressureWaiter();
			return new Promise((resolve) => {
				let pending = true;
				const handlerID = this.registerHandler({
					event: "backpressure-change",
					fn: (bp) => {
						if (bp !== 0 || !pending) return;
						pending = false;
						this.removeHandler({
							event: "backpressure-change",
							handlerID
						});
						this.removeBackpressureWaiter();
						resolve(null);
					}
				});
			});
		}
		registerHandler(args) {
			const { event, fn } = args;
			if (!event) throw new Error("missing handler event");
			if (!fn) throw new Error("missing handler fn");
			if (!ComponentAsyncState.EVENT_HANDLER_EVENTS.includes(event)) throw new Error(`unrecognized event handler [${event}]`);
			const handlerID = this.#$54++;
			this.#$31.push({
				id: handlerID,
				fn,
				event
			});
			return handlerID;
		}
		removeHandler(args) {
			const { event, handlerID } = args;
			this.#$31 = this.#$31.filter((handler) => handler.event !== event || handler.id !== handlerID);
		}
		getBackpressureWaiters() {
			return this.#$4;
		}
		addBackpressureWaiter() {
			this.#$4++;
		}
		removeBackpressureWaiter() {
			this.#$4--;
			if (this.#$4 < 0) throw new Error("unexepctedly negative number of backpressure waiters");
		}
		isExclusivelyLocked() {
			return this.#$4f !== null;
		}
		exclusivelyLockedBy(taskID) {
			return this.#$4f === taskID;
		}
		exclusiveLock(taskID) {
			if (taskID === void 0 || taskID === null) throw new Error("exclusive lock requires the acquiring task id");
			if (this.#$4f !== null) throw new Error(`component [${this.#$15}] exclusive lock held by task [${this.#$4f}], requested by [${taskID}]`);
			this.#$4f = taskID;
		}
		acquireExclusiveLock(taskID) {
			if (taskID === void 0 || taskID === null) throw new Error("exclusive lock requires the acquiring task id");
			if (this.#$4f === null) {
				this.#$4f = taskID;
				return;
			}
			if (this.#$4f === taskID) throw new Error(`task [${taskID}] already holds the lock for component [${this.#$15}]`);
			return new Promise((resolve) => {
				this.#$50.push({
					taskID,
					resolve
				});
			});
		}
		numWaitingToEnter() {
			return this.#$56;
		}
		addWaitingToEnter() {
			this.#$56++;
		}
		removeWaitingToEnter() {
			if (this.#$56 === 0) throw new Error("unexpectedly negative number of tasks waiting to enter");
			this.#$56--;
		}
		hasEnteringTask() {
			return this.#$21 !== null;
		}
		entrySlotBusy(taskID) {
			if (this.#$21 !== null) return true;
			if (this.#$23 !== null) return this.#$23 !== taskID;
			return this.#$24.length > 0;
		}
		waitForEntrySlot(taskID) {
			return new Promise((resolve) => {
				this.#$24.push({
					taskID,
					resolve
				});
			});
		}
		passEntrySlot(taskID) {
			if (this.#$23 !== taskID) return false;
			this.#$23 = null;
			this.#handOffEntrySlot();
			return true;
		}
		#handOffEntrySlot() {
			if (this.#$21 !== null || this.#$23 !== null) return;
			const next = this.#$24.shift();
			if (!next) {
				if (this.#$8b.size > 0) this.runTickLoop();
				return;
			}
			this.#$23 = next.taskID;
			next.resolve();
		}
		abandonEntrySlotWaiters() {
			this.#$23 = null;
			for (const waiter of this.#$24.splice(0)) waiter.resolve();
		}
		beginEntry(taskID) {
			if (this.#$21 !== null) throw new Error(`task [${taskID}] cannot enter component [${this.#$15}] while task [${this.#$21}] is entering`);
			if (this.#$23 === taskID) this.#$23 = null;
			this.#$21 = taskID;
		}
		endEntry(taskID) {
			if (this.#$21 !== taskID) return false;
			this.#$21 = null;
			this.#handOffEntrySlot();
			return true;
		}
		abandonLockWaiters() {
			const waiters = this.#$50.splice(0);
			for (const waiter of waiters) waiter.resolve();
		}
		cancelExclusiveLockWaiter(taskID) {
			const idx = this.#$50.findIndex((waiter) => waiter.taskID === taskID);
			if (idx === -1) return false;
			const [waiter] = this.#$50.splice(idx, 1);
			waiter.resolve();
			return true;
		}
		exclusiveRelease(taskID) {
			if (this.#$4f !== taskID) return false;
			this.#$4f = null;
			const handlers = this.#$57;
			if (handlers?.callbacks.length) {
				while (handlers.next < handlers.callbacks.length) {
					const index = handlers.next++;
					const fn = handlers.callbacks[index];
					handlers.callbacks[index] = void 0;
					try {
						fn();
					} catch (err) {
						throw err;
					}
				}
				handlers.callbacks.length = 0;
				handlers.next = 0;
			}
			this.#scheduleLockHandoff();
			return true;
		}
		#scheduleLockHandoff() {
			if (this.#$4e || this.#$50.length === 0) return;
			this.#$4e = true;
			queueMicrotask(() => {
				this.#$4e = false;
				if (this.#$4f !== null) return;
				const next = this.#$50.shift();
				if (!next) return;
				this.#$4f = next.taskID;
				next.resolve();
			});
		}
		onNextExclusiveRelease(fn) {
			(this.#$57 ??= {
				callbacks: [],
				next: 0
			}).callbacks.push(fn);
		}
		async waitForExclusiveRelease() {
			while (this.isExclusivelyLocked()) await new Promise((resolve) => this.onNextExclusiveRelease(resolve));
		}
		#getSuspendedTaskMeta(taskID) {
			const metas = [...this.#$8b.values()].filter((meta) => meta.thread.taskID() === taskID);
			return metas.find((meta) => meta.cancellable && this.suspendedThreadReady(meta.thread)) ?? metas[0];
		}
		suspendTask(args) {
			const { task, ...opts } = args;
			task.endInitialInvocationOnBlock();
			return this.suspendThread({
				thread: task.defaultThread(),
				...opts
			});
		}
		resumeTaskByID(taskID) {
			const meta = this.#getSuspendedTaskMeta(taskID);
			return meta ? this.resumeThread(meta.thread) : false;
		}
		suspendedTaskReady(taskID) {
			const meta = this.#getSuspendedTaskMeta(taskID);
			return meta ? this.suspendedThreadReady(meta.thread) : false;
		}
		suspendedTaskCancellable(taskID) {
			return !!this.#getSuspendedTaskMeta(taskID)?.cancellable;
		}
		isTaskSuspended(taskID) {
			return !!this.#getSuspendedTaskMeta(taskID);
		}
		*suspendedTaskMetas() {
			for (const meta of this.#$8b.values()) yield {
				...meta,
				task: meta.thread.task()
			};
		}
		noteUnresolvedExit(task) {
			this.#$96.add(task);
			$cm$checkForDeadlock(this.#$16.deadlock);
		}
		*unresolvedExitedTasks() {
			for (const task of this.#$96) {
				const root = task.getRootTask();
				if (root.isResolvedState() || root.isRejected()) this.#$96.delete(task);
				else yield task;
			}
		}
		#removeSuspendedThreadMeta(thread) {
			const meta = this.#$8b.get(thread);
			this.#$8b.delete(thread);
			return meta;
		}
		suspendThread(args) {
			const { thread, readyFn, cancellable, onResume, suspended = false, switching = false } = args;
			if (thread.componentIdx() !== this.#$15) throw new Error("assert: thread component idx should match async state");
			if (this.#$8b.has(thread)) throw new Error(`thread [${thread.id()}] already suspended`);
			let promise;
			let resume;
			if (onResume) resume = () => onResume(!thread.isCancelled() && !thread.isRejected() && !this.isTrapped());
			else {
				const resolvers = $cm$promiseWithResolvers();
				promise = resolvers.promise;
				resume = () => resolvers.resolve(!thread.isCancelled() && !thread.isRejected() && !this.isTrapped());
			}
			if (this.#$16.storeTrap.stopped) {
				this.markTrapped(this.#$16.storeTrap.error);
				resume();
				return promise;
			}
			this.#$8b.set(thread, {
				thread,
				cancellable,
				readyFn,
				resume,
				suspended
			});
			thread.notifyProgress();
			this.runTickLoop();
			$cm$checkForDeadlock(this.#$16.deadlock);
			if (!switching) this.checkSyncCallBlocked();
			return promise;
		}
		resumeThread(thread) {
			const meta = this.#removeSuspendedThreadMeta(thread);
			if (!meta) return false;
			meta.resume();
			return true;
		}
		markThreadReady(thread) {
			const meta = this.#$8b.get(thread);
			if (!meta || !meta.suspended) return false;
			meta.suspended = false;
			meta.readyFn = () => true;
			this.runTickLoop();
			return true;
		}
		isThreadSuspended(thread) {
			return this.#$8b.get(thread)?.suspended ?? false;
		}
		isThreadReady(thread) {
			const meta = this.#$8b.get(thread);
			return !!meta && !meta.suspended && this.suspendedThreadReady(thread);
		}
		suspendedThreadReady(thread) {
			const meta = this.#$8b.get(thread);
			if (!meta) return false;
			if (!meta.readyFn) throw new Error(`suspended thread [${thread.id()}] is missing a readiness function`);
			if (this.isTrapped() || meta.thread.isRejected()) return true;
			if (!meta.readyFn()) return false;
			if (!meta.thread.isImplicit()) return true;
			const task = meta.thread.task();
			return !task.needsExclusiveLock() || !this.isExclusivelyLocked() || this.exclusivelyLockedBy(task.id());
		}
		addPendingTaskStart() {
			this.#$62++;
		}
		removePendingTaskStart() {
			this.#$62--;
		}
		hasPendingSchedulerWork() {
			if (this.#$62 > 0) return true;
			if (this.#$4e) return true;
			if (this.#$8b.size === 0 || this.#heldBySyncCall()) return false;
			for (const meta of this.#$8b.values()) if (this.suspendedThreadReady(meta.thread)) return true;
			return false;
		}
		hasSyncCallCandidate() {
			for (const thread of this.#$8b.keys()) {
				if (!thread.hasIndex()) continue;
				if (this.suspendedThreadReady(thread)) return true;
			}
			return false;
		}
		hasRunningStackWithin(call) {
			if (this.#$62 > 0 || this.#$4e) return true;
			const data = this.threads.data();
			for (let i = 2; i < data.length; i += 2) {
				const thread = data[i];
				if (thread === null || typeof thread !== "object") continue;
				if (this.#$8b.has(thread) || !$cm$isWithinSyncCall(thread.task(), call)) continue;
				const callee = thread.awaitedCallee();
				if (callee !== null && !this.#calleeLetsCallerRun(callee)) continue;
				return true;
			}
			return false;
		}
		#calleeLetsCallerRun(callee) {
			if (callee.isResolvedState() || callee.isRejected()) return true;
			if (callee.hasEntered()) return false;
			for (const state of this.#$16.deadlock.asyncState.values()) if (state.componentIdx() === callee.componentIdx()) return !state.isTaskSuspended(callee.id());
			return true;
		}
		checkSyncCallBlocked() {
			return $cm$checkSyncCallBlocked(this.#$16.deadlock);
		}
		beginSyncCall(task) {
			this.#$16.deadlock.storeAsyncState.syncCalls.push({
				componentIdx: this.#$15,
				task
			});
		}
		endSyncCall(task) {
			const storeAsyncState = this.#$16.deadlock.storeAsyncState;
			const syncCalls = storeAsyncState.syncCalls;
			if (syncCalls.length === 1 && syncCalls[0].task === task) syncCalls.pop();
			else {
				const idx = syncCalls.findIndex((call) => call.task === task);
				if (idx === -1) return;
				syncCalls.splice(idx, 1);
			}
			const top = syncCalls.at(-1);
			const held = storeAsyncState.heldResumptions;
			for (let i = 0; i < held.length;) {
				const { task: heldTask, resume } = held[i];
				if (top !== void 0 && !$cm$isWithinSyncCall(heldTask, top)) {
					i++;
					continue;
				}
				held.splice(i, 1);
				resume();
			}
			for (const state of this.#$16.deadlock.asyncState.values()) if (state.hasPendingSchedulerWork()) state.runTickLoop();
		}
		resumeWhenNotHeld(task, resume) {
			const storeAsyncState = this.#$16.deadlock.storeAsyncState;
			const call = storeAsyncState.syncCalls.at(-1);
			if (call === void 0 || task === null || task === void 0 || $cm$isWithinSyncCall(task, call)) {
				resume();
				return;
			}
			storeAsyncState.heldResumptions.push({
				task,
				resume
			});
		}
		#heldBySyncCall() {
			const top = this.#$16.deadlock.storeAsyncState.syncCalls.at(-1);
			return top !== void 0 && top.componentIdx !== this.#$15;
		}
		stop() {
			this.#$92?.();
			this.#$92 = null;
			this.abandonLockWaiters();
			this.abandonEntrySlotWaiters();
			const held = this.#$16.deadlock.storeAsyncState.heldResumptions;
			for (let i = 0; i < held.length;) {
				if (held[i].task.componentIdx() !== this.#$15) {
					i++;
					continue;
				}
				const [{ resume }] = held.splice(i, 1);
				resume();
			}
			for (const thread of [...this.#$8b.keys()]) this.resumeThread(thread);
		}
		runTickLoop() {
			if (this.#$16.storeTrap.stopped || this.#$92 !== null) return;
			const run = () => {
				if (this.#$16.storeTrap.stopped) {
					this.#$92 = null;
					return;
				}
				const result = this.tick();
				if (this.#$16.storeTrap.stopped || result === $cm$TICK_DONE) {
					this.#$92 = null;
					return;
				}
				if (result === $cm$TICK_IDLE) $cm$checkForDeadlock(this.#$16.deadlock);
				this.#$92 = result === $cm$TICK_RESUMED ? $cm$onNextMacrotask(run) : $cm$afterDelay(run, $cm$IDLE_POLL_MS);
			};
			this.#$92 = $cm$onNextMacrotask(run);
		}
		tick() {
			const held = this.#heldBySyncCall();
			for (const [thread, meta] of this.#$8b) {
				if (!meta || !meta.readyFn) throw new Error(`missing/invalid thread meta despite thread [${thread.id()}] being present`);
				if (this.isTrapped() || meta.thread.isRejected()) {
					this.resumeThread(thread);
					return $cm$TICK_RESUMED;
				}
				if (held || !this.suspendedThreadReady(thread)) continue;
				this.resumeThread(thread);
				return $cm$TICK_RESUMED;
			}
			return this.#$8b.size > 0 ? $cm$TICK_IDLE : $cm$TICK_DONE;
		}
		createWaitable(args) {
			const Waitable = this.#$16.Waitable;
			if (!Waitable) throw new TypeError("this component state does not support waitables");
			return new Waitable({ target: args?.target });
		}
	};
}
let $cm$sharedComponentAsyncState;
function $cm$initializeComponentAsyncStateClass(context) {
	const ComponentAsyncState = $cm$sharedComponentAsyncState ??= $cm$defineComponentAsyncState();
	class ContextComponentAsyncState extends ComponentAsyncState {
		constructor(options) {
			super(context, options);
		}
	}
	return $cm$withConstructorStatics(ContextComponentAsyncState, {
		EVENT_HANDLER_EVENTS: {
			value: [...ComponentAsyncState.EVENT_HANDLER_EVENTS],
			enumerable: true
		},
		TickResult: {
			value: { ...ComponentAsyncState.TickResult },
			enumerable: true
		}
	});
}
const $cm$postReturnTrap = (context, componentIdx, error) => {
	let trap;
	if (error instanceof context.RuntimeError) trap = error;
	else {
		const message = /call stack|stack overflow|too much recursion/i.test(error?.message ?? "") ? context.stackOverflow : context.uncaughtException;
		trap = new context.RuntimeError(message, { cause: error });
	}
	$cm$getOrCreateAsyncState(context.lookup, componentIdx).markTrapped(trap);
	return trap;
};
const $cm$RESOURCE_TABLE_OWN = 2 ** 32;
const $cm$MAX_HANDLE_INDEX = 2 ** 28 - 1;
const $cm$tableGet = (context, table, handle) => {
	const scope = table[handle * 2];
	const value = $cm$checkedEntryValue(context, table, handle, scope);
	const own = value >= $cm$RESOURCE_TABLE_OWN;
	return {
		rep: own ? value - $cm$RESOURCE_TABLE_OWN : value,
		scope,
		own
	};
};
const $cm$tableFlag = $cm$RESOURCE_TABLE_FLAG;
const $cm$tableOwn = $cm$RESOURCE_TABLE_OWN;
const $cm$getHandleIndexSpace = (spaces, key) => {
	let space = spaces.get(key);
	if (space === void 0) {
		space = {
			next: 1,
			free: [],
			alloc() {
				if (this.free.length > 0) return this.free.pop();
				if (this.next > $cm$MAX_HANDLE_INDEX) throw new WebAssembly.RuntimeError("handle table full");
				return this.next++;
			},
			release(index) {
				this.free.push(index);
			}
		};
		spaces.set(key, space);
	}
	return space;
};
const $cm$tableCreateOwn = (spaces, table, rep, trackRep = true) => {
	rep >>>= 0;
	if (trackRep) table._createdReps.add(rep);
	const handle = $cm$getHandleIndexSpace(spaces, table._componentIdx ?? table).alloc();
	table[handle * 2] = 0;
	table[handle * 2 + 1] = rep + $cm$RESOURCE_TABLE_OWN;
	return handle;
};
const $cm$tableRemove = (context, table, handle, requireOwn = false) => {
	const scope = table[handle * 2];
	const value = $cm$checkedEntryValue(context, table, handle, scope);
	const own = value >= $cm$RESOURCE_TABLE_OWN;
	const rep = own ? value - $cm$RESOURCE_TABLE_OWN : value;
	if (requireOwn && !own) throw new context.RuntimeError("cannot lift a borrow handle as own");
	if (own && scope !== 0) throw new context.RuntimeError("cannot remove owned resource while borrowed");
	const borrowTask = own ? void 0 : context.scopeTasks.get(scope);
	table[handle * 2] = $cm$RESOURCE_TABLE_FLAG;
	table[handle * 2 + 1] = 0;
	$cm$getHandleIndexSpace(context.indexSpaces, table._componentIdx ?? table).release(handle);
	borrowTask?.removeBorrowedHandle();
	return {
		rep,
		scope,
		own
	};
};
const $cm$isInt8 = (value) => typeof value === "number" && value === value << 24 >> 24;
const $cm$isUint8 = (value) => typeof value === "number" && value === (value & 255);
const $cm$isInt16 = (value) => typeof value === "number" && value === value << 16 >> 16;
const $cm$isUint16 = (value) => typeof value === "number" && value === (value & 65535);
const $cm$isInt32 = (value) => typeof value === "number" && value === value >> 0;
const $cm$isUint32 = (value) => typeof value === "number" && value === value >>> 0;
const $cm$isInt64 = (value) => typeof value === "bigint" && value === BigInt.asIntN(64, value);
const $cm$isUint64 = (value) => typeof value === "bigint" && value === BigInt.asUintN(64, value);
function $cm$invalidNumericPrimitive(type, value) {
	throw new TypeError(`invalid ${type} value [${value}]`);
}
const $cm$toInt64 = (context, value) => {
	const converted = BigInt(value);
	if (context.strict && !$cm$isInt64(converted)) $cm$invalidNumericPrimitive("s64", converted);
	return BigInt.asIntN(64, converted);
};
const $cm$toUint64 = (context, value) => {
	const converted = BigInt(value);
	if (context.strict && !$cm$isUint64(converted)) $cm$invalidNumericPrimitive("u64", converted);
	return BigInt.asUintN(64, converted);
};
const $cm$isValidNumericPrimitive = (type, value) => {
	switch (type) {
		case "bool": return value === 0 || value === 1;
		case "s8": return $cm$isInt8(value);
		case "u8": return $cm$isUint8(value);
		case "s16": return $cm$isInt16(value);
		case "u16": return $cm$isUint16(value);
		case "s32": return $cm$isInt32(value);
		case "u32": return $cm$isUint32(value);
		case "s64": return $cm$isInt64(value);
		case "u64": return $cm$isUint64(value);
		case "f32":
		case "f64": return typeof value === "number";
		default: return false;
	}
};
const $cm$requireValidNumericPrimitive = (type, value) => {
	if (!$cm$isValidNumericPrimitive(type, value)) $cm$invalidNumericPrimitive(type, value);
	return true;
};
const $cm$emptyFunc = () => {};
const $cm$dataView = (context, memory) => context.view.buffer === memory.buffer ? context.view : context.view = new DataView(memory.buffer);
const $cm$nonAscii = /[^\x00-\x7f]/;
function $cm$requireString(value) {
	if (typeof value !== "string") throw new TypeError("expected a string, received [" + typeof value + "]");
	return value;
}
function $cm$utf8Size(s) {
	if (s.length >= 256 && !$cm$nonAscii.test(s)) return s.length;
	let len = 0;
	for (let i = 0; i < s.length; i++) {
		const ch = s.charCodeAt(i);
		if (ch < 128) len += 1;
		else if (ch < 2048) len += 2;
		else if (ch >= 55296 && ch <= 56319 && i + 1 < s.length && (s.charCodeAt(i + 1) & 64512) === 56320) {
			len += 4;
			i++;
		} else len += 3;
	}
	return len;
}
function $cm$writeUtf8(encoder, s, ptr, len, memory, shortAscii = false) {
	const out = new Uint8Array(memory.buffer, ptr, len);
	if (shortAscii && len <= 32 && len === s.length) {
		for (let i = 0; i < len; i++) out[i] = s.charCodeAt(i);
		return {
			ptr,
			len
		};
	}
	const { read, written } = encoder.encodeInto(s, out);
	if (read !== s.length || written !== len) $cm$finishUtf8(s, read, out, written);
	return {
		ptr,
		len
	};
}
function $cm$finishUtf8(s, read, out, written) {
	const failure = "failed to encode whole string";
	if (read >>> 0 !== read || read > s.length || written >>> 0 !== written || written > out.length) throw new Error(failure);
	if (read > 0 && (s.charCodeAt(read - 1) & 64512) === 55296 && (s.charCodeAt(read) & 64512) === 56320) throw new Error(failure);
	for (let i = read; i < s.length; i++) {
		let scalar = s.charCodeAt(i);
		let size = 3;
		if (scalar < 128) size = 1;
		else if (scalar < 2048) size = 2;
		else if ((scalar & 63488) === 55296) {
			const next = s.charCodeAt(i + 1);
			if (scalar < 56320 && (next & 64512) === 56320) {
				scalar = 65536 + (scalar - 55296 << 10) + (next - 56320);
				size = 4;
				i++;
			} else scalar = 65533;
		}
		if (written + size > out.length) throw new Error(failure);
		if (size === 1) {
			out[written++] = scalar;
			continue;
		}
		if (size === 2) out[written++] = 192 | scalar >> 6;
		else if (size === 3) out[written++] = 224 | scalar >> 12;
		else {
			out[written++] = 240 | scalar >> 18;
			out[written++] = 128 | scalar >> 12 & 63;
		}
		if (size > 2) out[written++] = 128 | scalar >> 6 & 63;
		out[written++] = 128 | scalar & 63;
	}
	if (written !== out.length) throw new Error(failure);
}
const $cm$utf8Encode = (encoder, value, realloc, memory, shortAscii = false) => {
	const s = $cm$requireString(value);
	if (s.length === 0) return {
		ptr: 1,
		len: 0
	};
	const len = $cm$utf8Size(s);
	return $cm$writeUtf8(encoder, s, realloc(0, 0, 1, len), len, memory, shortAscii);
};
const $cm$MAX_LENGTH = 2 ** 28 - 1;
function $cm$defineRepTable() {
	return class RepTable {
		#$16;
		#$87;
		#$18 = [0, null];
		#$7f = 0;
		target;
		#$82 = null;
		constructor(context, store, args) {
			this.#$16 = context;
			this.#$87 = store;
			this.target = args?.target;
			this.#$82 = args?.space ?? null;
		}
		data() {
			return this.#$18;
		}
		#slot(rep) {
			if (!Number.isInteger(rep) || rep <= 0 || rep > $cm$MAX_LENGTH) return -1;
			const idx = rep * 2;
			return idx < this.#$18.length ? idx : -1;
		}
		insert(val) {
			if (this.#$82 !== null) {
				const rep = this.#$82.alloc();
				this.#$18[rep * 2] = val;
				this.#$18[rep * 2 + 1] = null;
				this.#$7f += 1;
				return rep;
			}
			const freeIdx = this.#$18[0];
			if (freeIdx === 0) {
				const rep = this.#$18.length >> 1;
				if (rep > $cm$MAX_LENGTH) throw new this.#$16.RuntimeError("handle table full");
				this.#$18.push(val);
				this.#$18.push(null);
				this.#$7f += 1;
				return rep;
			}
			const placementIdx = freeIdx * 2;
			SAFETY: if (this.#$18[placementIdx] !== this.#$87.free) throw new Error("corrupt rep table freelist: head does not point at a freed slot");
			this.#$18[0] = this.#$18[placementIdx + 1];
			this.#$18[placementIdx] = val;
			this.#$18[placementIdx + 1] = null;
			this.#$7f += 1;
			return freeIdx;
		}
		get(rep) {
			if (rep === 0) throw new this.#$16.RuntimeError("invalid resource rep during get, (cannot be 0)");
			const baseIdx = this.#slot(rep);
			if (baseIdx < 0) return;
			const val = this.#$18[baseIdx];
			if (val === this.#$87.free) return;
			return val;
		}
		contains(rep) {
			if (rep === 0) throw new this.#$16.RuntimeError("invalid resource rep during contains, (cannot be 0)");
			const baseIdx = this.#slot(rep);
			if (baseIdx < 0) return false;
			const val = this.#$18[baseIdx];
			return val !== this.#$87.free && !!val;
		}
		remove(rep) {
			if (rep === 0) throw new this.#$16.RuntimeError("invalid resource rep during remove, (cannot be 0)");
			const baseIdx = this.#slot(rep);
			if (baseIdx < 0) throw new this.#$16.RuntimeError(`unknown handle index ${rep >>> 0}`);
			if (this.#$82 !== null) {
				const val = this.#$18[baseIdx];
				if (val === void 0 || val === this.#$87.free) throw new this.#$16.RuntimeError(`unknown handle index ${rep >>> 0}`);
				this.#$18[baseIdx] = this.#$87.free;
				this.#$18[baseIdx + 1] = null;
				this.#$7f -= 1;
				this.#$82.release(rep);
				return val;
			}
			const val = this.#$18[baseIdx];
			if (val === this.#$87.free) throw new this.#$16.RuntimeError(`double removal of rep [${rep >>> 0}] (already freed)`);
			this.#$18[baseIdx] = this.#$87.free;
			this.#$18[baseIdx + 1] = this.#$18[0];
			this.#$18[0] = rep;
			this.#$7f -= 1;
			return val;
		}
		size() {
			return this.#$7f;
		}
		clear() {
			if (this.#$82) {
				for (let rep = 1; rep < this.#$18.length / 2; rep++) if (this.#$18[rep * 2 + 1] === null && this.#$18[rep * 2] !== this.#$87.free) this.#$82.release(rep);
			}
			this.#$7f = 0;
			this.#$18 = [0, null];
		}
	};
}
let $cm$sharedRepTable;
function $cm$initializeRepTableClass(context) {
	const RepTable = $cm$sharedRepTable ??= $cm$defineRepTable();
	const store = { free: Symbol("RepTable.free") };
	class ContextRepTable extends RepTable {
		constructor(options) {
			super(context, store, options);
		}
	}
	return $cm$withConstructorStatics(ContextRepTable, { FREE: {
		value: store.free,
		enumerable: true
	} });
}
const $cm$initializeRuntimeErrorConstructor = (platform) => platform.RuntimeError;
const $cm$initializeComponentErrorClass = () => {
	class ComponentError extends Error {
		constructor(value) {
			const enumerable = typeof value !== "string";
			super(enumerable ? `${String(value)} (see error.payload)` : value);
			Object.defineProperty(this, "payload", {
				value,
				enumerable
			});
		}
	}
	return ComponentError;
};
const $cm$initializeFileCompileCache = (nodejsCompat) => {
	return {
		node: !!(nodejsCompat && globalThis.process?.versions?.node),
		fs: void 0
	};
};
const $cm$base64Compile = (context, encoded) => {
	const bytes = typeof Uint8Array.fromBase64 === "function" ? Uint8Array.fromBase64(encoded) : Uint8Array.from(atob(encoded), (byte) => byte.charCodeAt(0));
	return context.WebAssembly.compile(bytes);
};
const $cm$fetchCompile = async (context, url) => {
	if (url.protocol === "file:" && context.nodejsCompat && context.fileCache.node) {
		const moduleUrl = new URL("node:fs/promises");
		context.fileCache.fs ??= await import(moduleUrl.href);
		return context.WebAssembly.compile(await context.fileCache.fs.readFile(url));
	}
	return fetch(url).then(context.WebAssembly.compileStreaming);
};
const $cm$instantiateCore = (platform, module, imports) => platform.instantiate(module, imports);
const $cm$finalizationRegistryCreate = (cleanup) => {
	if (typeof FinalizationRegistry === "undefined") return { unregister() {} };
	return new FinalizationRegistry(cleanup);
};
function $cm$defineWaitable() {
	return class Waitable {
		#$15;
		#$60 = null;
		#$67;
		#$71;
		#$6b;
		#$99 = null;
		#$33 = false;
		#idx = null;
		target;
		constructor(args) {
			const { componentIdx } = args;
			this.#$15 = componentIdx;
			this.target = args.target;
			this.#resetPromise();
		}
		componentIdx() {
			return this.#$15;
		}
		isInSet() {
			return this.#$99 !== null;
		}
		hasSyncWaiter() {
			return this.#$33;
		}
		setSyncWaiter(value) {
			this.#$33 = value;
		}
		idx() {
			return this.#idx;
		}
		setIdx(idx) {
			if (idx === 0) throw new Error("waitable idx cannot be zero");
			this.#idx = idx;
		}
		setTarget(tgt) {
			this.target = tgt;
		}
		#resetPromise() {
			const { promise, resolve, reject } = $cm$promiseWithResolvers();
			this.#$67 = promise;
			this.#$71 = resolve;
			this.#$6b = reject;
		}
		resolve() {
			this.#$71();
		}
		reject(err) {
			this.#$6b(err);
		}
		promise() {
			return this.#$67;
		}
		hasPendingEvent() {
			return this.#$60 !== null;
		}
		setPendingEvent(fn) {
			this.#$60 = fn;
		}
		getPendingEvent() {
			if (this.#$60 === null) return null;
			const eventFn = this.#$60;
			this.#$60 = null;
			const e = eventFn();
			this.#resetPromise();
			return e;
		}
		join(waitableSet) {
			if (waitableSet === void 0) throw new TypeError("waitable set must be not be undefined");
			if (this.#$99) this.#$99.removeWaitable(this);
			this.#$99 = waitableSet;
			if (waitableSet) waitableSet.addWaitable(this);
		}
		drop() {
			this.join(null);
		}
		async waitForPendingEvent(args) {
			const { cstate } = args;
			if (!cstate) throw new TypeError("missing component state");
			if (this.#$99 !== null || this.#$33) throw new Error("waitable is already in a set/has a sync waiter");
			this.#$33 = true;
			try {
				await cstate.waitUntil({
					cancellable: false,
					readyFn: () => this.hasPendingEvent()
				});
			} finally {
				this.#$33 = false;
			}
		}
	};
}
let $cm$sharedWaitable;
function $cm$initializeWaitableClass() {
	const Waitable = $cm$sharedWaitable ??= $cm$defineWaitable();
	return class StoreWaitable extends Waitable {};
}
const $cm$SLOT_COUNT = 2;
function $cm$loadSlots(globals, next) {
	const previous = globals.storage;
	if (previous === next) return;
	for (let slot = 0; slot < $cm$SLOT_COUNT; slot++) {
		if (previous !== void 0) previous[slot] = globals.slots[slot].value;
		if (next !== void 0) globals.slots[slot].value = next[slot];
	}
	globals.storage = next;
	globals.loaded.value = next === void 0 ? 0 : 1;
}
function $cm$guardCannotLeave(context, componentIdx, fn, freshContextSlots = false) {
	const { registers } = context;
	return (...args) => {
		const state = $cm$getOrCreateAsyncState(context.lookup, componentIdx);
		const previousMayLeave = state.mayLeave;
		state.mayLeave = false;
		if (freshContextSlots) {
			const slots = [0, 0];
			registers.freshContextSlots = slots;
			const globals = registers.contextSlots?.components.find((other) => other.componentIdx === componentIdx);
			if (globals !== void 0) $cm$loadSlots(globals, slots);
		}
		try {
			return fn(...args);
		} finally {
			if (freshContextSlots) registers.freshContextSlots = void 0;
			state.mayLeave = previousMayLeave;
		}
	};
}
const $cm$initializeStreams = (RepTable) => new RepTable({ target: "global stream map" });
const $cm$initializeFutures = (RepTable) => new RepTable({ target: "global future map" });
const $cm$decodeUtf8 = (RuntimeError, decoder, input, shortAscii = false) => {
	ascii: if (shortAscii && input instanceof Uint8Array && input.length > 0 && input.length <= 32) {
		const length = input.length;
		if (length === 2) {
			const a = input[0], b = input[1];
			if ((a | b) >= 128) break ascii;
			return String.fromCharCode(a, b);
		}
		let text = "";
		let i = 0;
		for (; i + 4 <= length; i += 4) {
			const a = input[i], b = input[i + 1], c = input[i + 2], d = input[i + 3];
			if ((a | b | c | d) >= 128) break ascii;
			text += String.fromCharCode(a, b, c, d);
		}
		for (; i < length; i++) {
			const byte = input[i];
			if (byte >= 128) break ascii;
			text += String.fromCharCode(byte);
		}
		return text;
	}
	try {
		return decoder.decode(input);
	} catch (error) {
		if (!(error instanceof TypeError)) throw error;
		let bytes;
		try {
			bytes = ArrayBuffer.isView(input) ? new Uint8Array(input.buffer, input.byteOffset, input.byteLength) : new Uint8Array(input);
		} catch {
			throw error;
		}
		for (let i = 0; i < bytes.length; i++) {
			const lead = bytes[i];
			if (lead < 128) continue;
			const count = lead >= 194 && lead <= 223 ? 1 : lead >= 224 && lead <= 239 ? 2 : lead >= 240 && lead <= 244 ? 3 : -1;
			if (count < 0) throw new RuntimeError("invalid utf-8");
			for (let j = 1; j <= count; j++) {
				if (i + j >= bytes.length) throw new RuntimeError("incomplete utf-8 byte sequence");
				const byte = bytes[i + j];
				if (byte < 128 || byte > 191 || j === 1 && (lead === 224 && byte < 160 || lead === 237 && byte > 159 || lead === 240 && byte < 144 || lead === 244 && byte > 143)) throw new RuntimeError("invalid utf-8");
			}
			i += count;
		}
		throw error;
	}
};
const guardCannotLeave = $cm$guardCannotLeave;
const _checkIdle = $cm$checkIdle;
const getOrCreateAsyncState = $cm$getOrCreateAsyncState;
const _guardMayLeave = $cm$guardMayLeave;
const _guardTrap = $cm$guardTrap;
const _jcoInitializeComponentAsyncStateClass = $cm$initializeComponentAsyncStateClass;
const _jcoInitializeCoreTrapMessages = $cm$initializeCoreTrapMessages;
const _jcoInitializeStoreTrap = $cm$initializeStoreTrap;
const _postReturnTrap = $cm$postReturnTrap;
const _reportTrap = $cm$reportTrap;
const _stopInstance = $cm$stopInstance;
const _whenIdle = $cm$whenIdle;
const _requireValidNumericPrimitive = $cm$requireValidNumericPrimitive;
const toInt64 = $cm$toInt64;
const toUint64 = $cm$toUint64;
const base64Compile = $cm$base64Compile;
const fetchCompile = $cm$fetchCompile;
const finalizationRegistryCreate = $cm$finalizationRegistryCreate;
const _jcoInitializeComponentErrorClass = $cm$initializeComponentErrorClass;
const _jcoInitializeFileCompileCache = $cm$initializeFileCompileCache;
const _jcoInitializeRepTableClass = $cm$initializeRepTableClass;
const _jcoInitializeRuntimeErrorConstructor = $cm$initializeRuntimeErrorConstructor;
const instantiateCore = $cm$instantiateCore;
const _jcoInitializeFutures = $cm$initializeFutures;
const dataView = $cm$dataView;
const emptyFunc = $cm$emptyFunc;
const _decodeUtf8 = $cm$decodeUtf8;
const rscTableCreateOwn = $cm$tableCreateOwn;
const T_FLAG = $cm$tableFlag;
const rscTableGet = $cm$tableGet;
const T_OWN = $cm$tableOwn;
const rscTableRemove = $cm$tableRemove;
const _jcoInitializeStreams = $cm$initializeStreams;
const _utf8AllocateAndEncode = $cm$utf8Encode;
const _jcoInitializeWaitableClass = $cm$initializeWaitableClass;
const _jcoDataViewCacheContext = { view: new DataView(new ArrayBuffer(0)) };
const _jcoStrictNumericContext = { strict: false };
const TEXT_DECODER_UTF8 = new TextDecoder("utf-8", {
	fatal: true,
	ignoreBOM: true
});
const TEXT_ENCODER_UTF8 = new TextEncoder();
const HANDLE_INDEX_SPACES = new Map();
const _jcoResourceTableGetContext = { RuntimeError: WebAssembly.RuntimeError };
const RESOURCE_SCOPE_TASKS = new Map();
const _jcoResourceRemoveContext = {
	RuntimeError: WebAssembly.RuntimeError,
	indexSpaces: HANDLE_INDEX_SPACES,
	scopeTasks: RESOURCE_SCOPE_TASKS
};
const ASYNC_STATE = new Map();
const Waitable = _jcoInitializeWaitableClass();
const RepTable = _jcoInitializeRepTableClass(_jcoResourceTableGetContext);
const INSTANCE_FLAGS = new Map();
const STORE_TRAP = _jcoInitializeStoreTrap();
const CORE_TRAP_MESSAGES = _jcoInitializeCoreTrapMessages({
	"unreachable": "wasm trap: wasm `unreachable` instruction executed",
	"memory access out of bounds": "wasm trap: out of bounds memory access",
	"divide by zero": "wasm trap: integer divide by zero",
	"remainder by zero": "wasm trap: integer divide by zero",
	"divide result unrepresentable": "wasm trap: integer overflow",
	"float unrepresentable in integer range": "wasm trap: invalid conversion to integer",
	"table index is out of bounds": "wasm trap: undefined element: out of bounds table access",
	"function signature mismatch": "wasm trap: indirect call type mismatch",
	"call stack exhausted": "wasm trap: call stack exhausted"
});
const _jcoComponentNormalizeTrapContext = {
	RuntimeError: WebAssembly.RuntimeError,
	messages: CORE_TRAP_MESSAGES
};
const STORE_ASYNC_STATE = {
	deadlockCheck: null,
	pendingHostOperations: 0,
	hostOperationsByComponent: null,
	hostWakeupScheduled: false,
	idleWaiters: new Set(),
	syncCalls: [],
	heldResumptions: []
};
const _jcoComponentDeadlockContext = {
	RuntimeError: WebAssembly.RuntimeError,
	storeTrap: STORE_TRAP,
	storeAsyncState: STORE_ASYNC_STATE,
	asyncState: ASYNC_STATE
};
const _jcoComponentStateLookupContext = {
	asyncState: ASYNC_STATE,
	ComponentAsyncState: _jcoInitializeComponentAsyncStateClass({
		RuntimeError: WebAssembly.RuntimeError,
		RepTable,
		indexSpaces: HANDLE_INDEX_SPACES,
		instanceFlags: INSTANCE_FLAGS,
		storeTrap: STORE_TRAP,
		normalization: _jcoComponentNormalizeTrapContext,
		cannotEnter: "wasm trap: cannot enter component instance",
		deadlock: _jcoComponentDeadlockContext,
		Waitable,
		reportTrap: (err) => _reportTrap(_jcoComponentReportTrapContext, err),
		checkIdle: () => _checkIdle(_jcoComponentIdleContext)
	})
};
const CURRENT_TASK_META = {};
const _jcoThreadLookupContext = {
	lookup: _jcoComponentStateLookupContext,
	registers: CURRENT_TASK_META
};
const WebAssemblyRuntimeError = _jcoInitializeRuntimeErrorConstructor(WebAssembly);
const ASYNC_TASKS_BY_COMPONENT_IDX = new Map();
const symbolDispose = Symbol.dispose || Symbol.for("dispose");
const STREAMS = _jcoInitializeStreams(RepTable);
const FUTURES = _jcoInitializeFutures(RepTable);
const _jcoComponentStopContext = {
	RuntimeError: WebAssembly.RuntimeError,
	storeTrap: STORE_TRAP,
	storeAsyncState: STORE_ASYNC_STATE,
	asyncState: ASYNC_STATE,
	tasks: ASYNC_TASKS_BY_COMPONENT_IDX,
	symbolDispose,
	RepTable,
	channels: [STREAMS, FUTURES]
};
const _jcoComponentIdleContext = {
	storeTrap: STORE_TRAP,
	storeAsyncState: STORE_ASYNC_STATE,
	tasks: ASYNC_TASKS_BY_COMPONENT_IDX
};
const _jcoComponentReportTrapContext = {
	RuntimeError: WebAssembly.RuntimeError,
	storeTrap: STORE_TRAP,
	normalization: _jcoComponentNormalizeTrapContext
};
const _jcoComponentPostReturnTrapContext = {
	RuntimeError: WebAssembly.RuntimeError,
	lookup: _jcoComponentStateLookupContext,
	stackOverflow: "wasm trap: call stack exhausted",
	uncaughtException: "wasm trap: uncaught exception propagated out of component"
};
const _jcoComponentMayLeaveContext = {
	RuntimeError: WebAssembly.RuntimeError,
	instanceFlags: INSTANCE_FLAGS
};
const _jcoComponentRecordTrapContext = {
	RuntimeError: WebAssembly.RuntimeError,
	registers: CURRENT_TASK_META,
	lookup: _jcoComponentStateLookupContext
};
const _jcoBase64CompileContext = {
	WebAssembly,
	nodejsCompat: true
};
const _jcoFileCompileCache = _jcoInitializeFileCompileCache(true);
const _jcoFetchCompileContext = {
	WebAssembly,
	nodejsCompat: true,
	fileCache: _jcoFileCompileCache
};
const symbolRscHandle = Symbol("handle");
const HANDLE_TABLES = [];
const ComponentError = _jcoInitializeComponentErrorClass();
let _jcoSyncCallFailure = null;
let exports0;
let exports1;
let exports2;
let memory0;
let realloc0;
let postReturn0;
let postReturn1;
let postReturn2;
let postReturn3;
let postReturn4;
let postReturn5;
const handleTable0 = [T_FLAG, 0];
handleTable0._createdReps = new Set();
handleTable0._componentIdx = 0;
handleTable0._resourceKind = "guest-defined resource";
const finalizationRegistry0 = finalizationRegistryCreate((handle) => {
	const { rep } = rscTableRemove(_jcoResourceRemoveContext, handleTable0, handle);
	if (!STORE_TRAP.stopped) exports0["0"](rep);
});
HANDLE_TABLES[0] = handleTable0;
const handleTable1 = [T_FLAG, 0];
handleTable1._createdReps = new Set();
handleTable1._componentIdx = 1;
handleTable1._resourceKind = "guest-defined resource";
finalizationRegistryCreate((handle) => {
	const { rep } = rscTableRemove(_jcoResourceRemoveContext, handleTable1, handle);
	if (!STORE_TRAP.stopped) exports0["0"](rep);
});
HANDLE_TABLES[1] = handleTable1;
let exports1SerializeInst;
function serializeInst(arg0) {
	const callerFailure = _jcoSyncCallFailure;
	_jcoSyncCallFailure = null;
	try {
		getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).throwIfTrapped();
		var encodeRes = _utf8AllocateAndEncode(TEXT_ENCODER_UTF8, arg0, realloc0, memory0);
		var ptr0 = encodeRes.ptr;
		var len0 = encodeRes.len;
		let ret;
		try {
			ret = exports1SerializeInst(ptr0, len0);
		} catch (err) {
			if (typeof WebAssembly.Exception === "function" && err instanceof WebAssembly.Exception) err = new WebAssemblyRuntimeError("wasm trap: uncaught exception propagated out of component", { cause: err });
			getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).markTrapped(err);
			throw err;
		}
		let variant3;
		switch (dataView(_jcoDataViewCacheContext, memory0).getUint8(ret >>> 0, true)) {
			case 0:
				var ptr1 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 4, true) >>> 0;
				var len1 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 8, true);
				if (ptr1 < 0 || len1 < 0 || len1 > 0xfffffff || ptr1 > memory0.buffer.byteLength || len1 > Math.floor((memory0.buffer.byteLength - ptr1) / 1)) throw new WebAssemblyRuntimeError("wasm trap: out of bounds memory access");
				if (ptr1 % 1 !== 0) throw new TypeError(`list pointer [${ptr1}] is not aligned to 1`);
				variant3 = {
					tag: "ok",
					val: new Uint8Array(memory0.buffer, ptr1, len1).slice()
				};
				break;
			case 1:
				var ptr2 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 4, true) >>> 0;
				var len2 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 8, true) >>> 0;
				var buffer2 = memory0.buffer;
				if (ptr2 + len2 * 1 > buffer2.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
				variant3 = {
					tag: "err",
					val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer2, ptr2, len2))
				};
				break;
			default: throw new TypeError("invalid variant discriminant for expected");
		}
		const retCopy = variant3;
		if (_jcoSyncCallFailure !== null) throw _jcoSyncCallFailure.error;
		if (STORE_TRAP.stopped) throw STORE_TRAP.error;
		try {
			postReturn0(ret);
		} catch (err) {
			err = _postReturnTrap(_jcoComponentPostReturnTrapContext, 0, err);
			throw err;
		}
		if (typeof retCopy === "object" && retCopy.tag === "err") throw new ComponentError(retCopy.val);
		return retCopy.val;
	} finally {
		_jcoSyncCallFailure = callerFailure;
	}
}
let exports1DeserializeInst;
function deserializeInst(arg0) {
	const callerFailure = _jcoSyncCallFailure;
	_jcoSyncCallFailure = null;
	try {
		getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).throwIfTrapped();
		var val0 = arg0;
		var len0 = Array.isArray(val0) ? val0.length : val0.byteLength;
		var ptr0 = realloc0(0, 0, 1, len0 * 1);
		ptr0 >>>= 0;
		{
			const remaining = memory0.buffer.byteLength - ptr0;
			if (remaining < 0 || len0 > remaining) throw new WebAssemblyRuntimeError("realloc return: beyond end of memory");
		}
		let valData0;
		const valLenBytes0 = len0 * 1;
		if (Array.isArray(val0)) {
			let offset = 0;
			const dv0 = new DataView(memory0.buffer);
			for (const v of val0) {
				_requireValidNumericPrimitive("u8", v);
				dv0.setUint8(ptr0 + offset, v, true);
				offset += 1;
			}
		} else {
			valData0 = new Uint8Array(val0.buffer || val0, val0.byteOffset, valLenBytes0);
			new Uint8Array(memory0.buffer, ptr0, valLenBytes0).set(valData0);
		}
		let ret;
		try {
			ret = exports1DeserializeInst(ptr0, len0);
		} catch (err) {
			if (typeof WebAssembly.Exception === "function" && err instanceof WebAssembly.Exception) err = new WebAssemblyRuntimeError("wasm trap: uncaught exception propagated out of component", { cause: err });
			getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).markTrapped(err);
			throw err;
		}
		let variant3;
		switch (dataView(_jcoDataViewCacheContext, memory0).getUint8(ret >>> 0, true)) {
			case 0:
				var ptr1 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 4, true) >>> 0;
				var len1 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 8, true) >>> 0;
				var buffer1 = memory0.buffer;
				if (ptr1 + len1 * 1 > buffer1.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
				variant3 = {
					tag: "ok",
					val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer1, ptr1, len1))
				};
				break;
			case 1:
				var ptr2 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 4, true) >>> 0;
				var len2 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 8, true) >>> 0;
				var buffer2 = memory0.buffer;
				if (ptr2 + len2 * 1 > buffer2.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
				variant3 = {
					tag: "err",
					val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer2, ptr2, len2))
				};
				break;
			default: throw new TypeError("invalid variant discriminant for expected");
		}
		const retCopy = variant3;
		if (_jcoSyncCallFailure !== null) throw _jcoSyncCallFailure.error;
		if (STORE_TRAP.stopped) throw STORE_TRAP.error;
		try {
			postReturn0(ret);
		} catch (err) {
			err = _postReturnTrap(_jcoComponentPostReturnTrapContext, 0, err);
			throw err;
		}
		if (typeof retCopy === "object" && retCopy.tag === "err") throw new ComponentError(retCopy.val);
		return retCopy.val;
	} finally {
		_jcoSyncCallFailure = callerFailure;
	}
}
let exports1BlsSecretKeyGen;
function blsSecretKeyGen(arg0) {
	const callerFailure = _jcoSyncCallFailure;
	_jcoSyncCallFailure = null;
	try {
		getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).throwIfTrapped();
		var val0 = arg0;
		var len0 = Array.isArray(val0) ? val0.length : val0.byteLength;
		var ptr0 = realloc0(0, 0, 1, len0 * 1);
		ptr0 >>>= 0;
		{
			const remaining = memory0.buffer.byteLength - ptr0;
			if (remaining < 0 || len0 > remaining) throw new WebAssemblyRuntimeError("realloc return: beyond end of memory");
		}
		let valData0;
		const valLenBytes0 = len0 * 1;
		if (Array.isArray(val0)) {
			let offset = 0;
			const dv0 = new DataView(memory0.buffer);
			for (const v of val0) {
				_requireValidNumericPrimitive("u8", v);
				dv0.setUint8(ptr0 + offset, v, true);
				offset += 1;
			}
		} else {
			valData0 = new Uint8Array(val0.buffer || val0, val0.byteOffset, valLenBytes0);
			new Uint8Array(memory0.buffer, ptr0, valLenBytes0).set(valData0);
		}
		let ret;
		try {
			ret = exports1BlsSecretKeyGen(ptr0, len0);
		} catch (err) {
			if (typeof WebAssembly.Exception === "function" && err instanceof WebAssembly.Exception) err = new WebAssemblyRuntimeError("wasm trap: uncaught exception propagated out of component", { cause: err });
			getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).markTrapped(err);
			throw err;
		}
		let variant3;
		switch (dataView(_jcoDataViewCacheContext, memory0).getUint8(ret >>> 0, true)) {
			case 0:
				var ptr1 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 4, true) >>> 0;
				var len1 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 8, true);
				if (ptr1 < 0 || len1 < 0 || len1 > 0xfffffff || ptr1 > memory0.buffer.byteLength || len1 > Math.floor((memory0.buffer.byteLength - ptr1) / 1)) throw new WebAssemblyRuntimeError("wasm trap: out of bounds memory access");
				if (ptr1 % 1 !== 0) throw new TypeError(`list pointer [${ptr1}] is not aligned to 1`);
				variant3 = {
					tag: "ok",
					val: new Uint8Array(memory0.buffer, ptr1, len1).slice()
				};
				break;
			case 1:
				var ptr2 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 4, true) >>> 0;
				var len2 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 8, true) >>> 0;
				var buffer2 = memory0.buffer;
				if (ptr2 + len2 * 1 > buffer2.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
				variant3 = {
					tag: "err",
					val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer2, ptr2, len2))
				};
				break;
			default: throw new TypeError("invalid variant discriminant for expected");
		}
		const retCopy = variant3;
		if (_jcoSyncCallFailure !== null) throw _jcoSyncCallFailure.error;
		if (STORE_TRAP.stopped) throw STORE_TRAP.error;
		try {
			postReturn0(ret);
		} catch (err) {
			err = _postReturnTrap(_jcoComponentPostReturnTrapContext, 0, err);
			throw err;
		}
		if (typeof retCopy === "object" && retCopy.tag === "err") throw new ComponentError(retCopy.val);
		return retCopy.val;
	} finally {
		_jcoSyncCallFailure = callerFailure;
	}
}
let exports1BlsSecretFromSeedEip2333;
function blsSecretFromSeedEip2333(arg0, arg1) {
	const callerFailure = _jcoSyncCallFailure;
	_jcoSyncCallFailure = null;
	try {
		getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).throwIfTrapped();
		var val0 = arg0;
		var len0 = Array.isArray(val0) ? val0.length : val0.byteLength;
		var ptr0 = realloc0(0, 0, 1, len0 * 1);
		ptr0 >>>= 0;
		{
			const remaining = memory0.buffer.byteLength - ptr0;
			if (remaining < 0 || len0 > remaining) throw new WebAssemblyRuntimeError("realloc return: beyond end of memory");
		}
		let valData0;
		const valLenBytes0 = len0 * 1;
		if (Array.isArray(val0)) {
			let offset = 0;
			const dv0 = new DataView(memory0.buffer);
			for (const v of val0) {
				_requireValidNumericPrimitive("u8", v);
				dv0.setUint8(ptr0 + offset, v, true);
				offset += 1;
			}
		} else {
			valData0 = new Uint8Array(val0.buffer || val0, val0.byteOffset, valLenBytes0);
			new Uint8Array(memory0.buffer, ptr0, valLenBytes0).set(valData0);
		}
		var val1 = arg1;
		var len1 = val1.length;
		var ptr1 = realloc0(0, 0, 4, len1 * 4);
		ptr1 >>>= 0;
		if (ptr1 % 4 !== 0) throw new WebAssemblyRuntimeError("realloc return: result not aligned");
		{
			const remaining = memory0.buffer.byteLength - ptr1;
			if (remaining < 0 || len1 > Math.floor(remaining / 4)) throw new WebAssemblyRuntimeError("realloc return: beyond end of memory");
		}
		let valData1;
		const valLenBytes1 = len1 * 4;
		if (Array.isArray(val1)) {
			let offset = 0;
			const dv1 = new DataView(memory0.buffer);
			for (const v of val1) {
				_requireValidNumericPrimitive("u32", v);
				dv1.setUint32(ptr1 + offset, v, true);
				offset += 4;
			}
		} else {
			valData1 = new Uint8Array(val1.buffer || val1, val1.byteOffset, valLenBytes1);
			new Uint8Array(memory0.buffer, ptr1, valLenBytes1).set(valData1);
		}
		let ret;
		try {
			ret = exports1BlsSecretFromSeedEip2333(ptr0, len0, ptr1, len1);
		} catch (err) {
			if (typeof WebAssembly.Exception === "function" && err instanceof WebAssembly.Exception) err = new WebAssemblyRuntimeError("wasm trap: uncaught exception propagated out of component", { cause: err });
			getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).markTrapped(err);
			throw err;
		}
		let variant4;
		switch (dataView(_jcoDataViewCacheContext, memory0).getUint8(ret >>> 0, true)) {
			case 0:
				var ptr2 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 4, true) >>> 0;
				var len2 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 8, true);
				if (ptr2 < 0 || len2 < 0 || len2 > 0xfffffff || ptr2 > memory0.buffer.byteLength || len2 > Math.floor((memory0.buffer.byteLength - ptr2) / 1)) throw new WebAssemblyRuntimeError("wasm trap: out of bounds memory access");
				if (ptr2 % 1 !== 0) throw new TypeError(`list pointer [${ptr2}] is not aligned to 1`);
				variant4 = {
					tag: "ok",
					val: new Uint8Array(memory0.buffer, ptr2, len2).slice()
				};
				break;
			case 1:
				var ptr3 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 4, true) >>> 0;
				var len3 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 8, true) >>> 0;
				var buffer3 = memory0.buffer;
				if (ptr3 + len3 * 1 > buffer3.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
				variant4 = {
					tag: "err",
					val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer3, ptr3, len3))
				};
				break;
			default: throw new TypeError("invalid variant discriminant for expected");
		}
		const retCopy = variant4;
		if (_jcoSyncCallFailure !== null) throw _jcoSyncCallFailure.error;
		if (STORE_TRAP.stopped) throw STORE_TRAP.error;
		try {
			postReturn0(ret);
		} catch (err) {
			err = _postReturnTrap(_jcoComponentPostReturnTrapContext, 0, err);
			throw err;
		}
		if (typeof retCopy === "object" && retCopy.tag === "err") throw new ComponentError(retCopy.val);
		return retCopy.val;
	} finally {
		_jcoSyncCallFailure = callerFailure;
	}
}
let exports1BlsPubkeyFromSecret;
function blsPubkeyFromSecret(arg0) {
	const callerFailure = _jcoSyncCallFailure;
	_jcoSyncCallFailure = null;
	try {
		getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).throwIfTrapped();
		var val0 = arg0;
		var len0 = Array.isArray(val0) ? val0.length : val0.byteLength;
		var ptr0 = realloc0(0, 0, 1, len0 * 1);
		ptr0 >>>= 0;
		{
			const remaining = memory0.buffer.byteLength - ptr0;
			if (remaining < 0 || len0 > remaining) throw new WebAssemblyRuntimeError("realloc return: beyond end of memory");
		}
		let valData0;
		const valLenBytes0 = len0 * 1;
		if (Array.isArray(val0)) {
			let offset = 0;
			const dv0 = new DataView(memory0.buffer);
			for (const v of val0) {
				_requireValidNumericPrimitive("u8", v);
				dv0.setUint8(ptr0 + offset, v, true);
				offset += 1;
			}
		} else {
			valData0 = new Uint8Array(val0.buffer || val0, val0.byteOffset, valLenBytes0);
			new Uint8Array(memory0.buffer, ptr0, valLenBytes0).set(valData0);
		}
		let ret;
		try {
			ret = exports1BlsPubkeyFromSecret(ptr0, len0);
		} catch (err) {
			if (typeof WebAssembly.Exception === "function" && err instanceof WebAssembly.Exception) err = new WebAssemblyRuntimeError("wasm trap: uncaught exception propagated out of component", { cause: err });
			getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).markTrapped(err);
			throw err;
		}
		let variant3;
		switch (dataView(_jcoDataViewCacheContext, memory0).getUint8(ret >>> 0, true)) {
			case 0:
				var ptr1 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 4, true) >>> 0;
				var len1 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 8, true);
				if (ptr1 < 0 || len1 < 0 || len1 > 0xfffffff || ptr1 > memory0.buffer.byteLength || len1 > Math.floor((memory0.buffer.byteLength - ptr1) / 1)) throw new WebAssemblyRuntimeError("wasm trap: out of bounds memory access");
				if (ptr1 % 1 !== 0) throw new TypeError(`list pointer [${ptr1}] is not aligned to 1`);
				variant3 = {
					tag: "ok",
					val: new Uint8Array(memory0.buffer, ptr1, len1).slice()
				};
				break;
			case 1:
				var ptr2 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 4, true) >>> 0;
				var len2 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 8, true) >>> 0;
				var buffer2 = memory0.buffer;
				if (ptr2 + len2 * 1 > buffer2.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
				variant3 = {
					tag: "err",
					val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer2, ptr2, len2))
				};
				break;
			default: throw new TypeError("invalid variant discriminant for expected");
		}
		const retCopy = variant3;
		if (_jcoSyncCallFailure !== null) throw _jcoSyncCallFailure.error;
		if (STORE_TRAP.stopped) throw STORE_TRAP.error;
		try {
			postReturn0(ret);
		} catch (err) {
			err = _postReturnTrap(_jcoComponentPostReturnTrapContext, 0, err);
			throw err;
		}
		if (typeof retCopy === "object" && retCopy.tag === "err") throw new ComponentError(retCopy.val);
		return retCopy.val;
	} finally {
		_jcoSyncCallFailure = callerFailure;
	}
}
let exports1BlsSign;
function blsSign(arg0, arg1) {
	const callerFailure = _jcoSyncCallFailure;
	_jcoSyncCallFailure = null;
	try {
		getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).throwIfTrapped();
		var val0 = arg0;
		var len0 = Array.isArray(val0) ? val0.length : val0.byteLength;
		var ptr0 = realloc0(0, 0, 1, len0 * 1);
		ptr0 >>>= 0;
		{
			const remaining = memory0.buffer.byteLength - ptr0;
			if (remaining < 0 || len0 > remaining) throw new WebAssemblyRuntimeError("realloc return: beyond end of memory");
		}
		let valData0;
		const valLenBytes0 = len0 * 1;
		if (Array.isArray(val0)) {
			let offset = 0;
			const dv0 = new DataView(memory0.buffer);
			for (const v of val0) {
				_requireValidNumericPrimitive("u8", v);
				dv0.setUint8(ptr0 + offset, v, true);
				offset += 1;
			}
		} else {
			valData0 = new Uint8Array(val0.buffer || val0, val0.byteOffset, valLenBytes0);
			new Uint8Array(memory0.buffer, ptr0, valLenBytes0).set(valData0);
		}
		var val1 = arg1;
		var len1 = Array.isArray(val1) ? val1.length : val1.byteLength;
		var ptr1 = realloc0(0, 0, 1, len1 * 1);
		ptr1 >>>= 0;
		{
			const remaining = memory0.buffer.byteLength - ptr1;
			if (remaining < 0 || len1 > remaining) throw new WebAssemblyRuntimeError("realloc return: beyond end of memory");
		}
		let valData1;
		const valLenBytes1 = len1 * 1;
		if (Array.isArray(val1)) {
			let offset = 0;
			const dv1 = new DataView(memory0.buffer);
			for (const v of val1) {
				_requireValidNumericPrimitive("u8", v);
				dv1.setUint8(ptr1 + offset, v, true);
				offset += 1;
			}
		} else {
			valData1 = new Uint8Array(val1.buffer || val1, val1.byteOffset, valLenBytes1);
			new Uint8Array(memory0.buffer, ptr1, valLenBytes1).set(valData1);
		}
		let ret;
		try {
			ret = exports1BlsSign(ptr0, len0, ptr1, len1);
		} catch (err) {
			if (typeof WebAssembly.Exception === "function" && err instanceof WebAssembly.Exception) err = new WebAssemblyRuntimeError("wasm trap: uncaught exception propagated out of component", { cause: err });
			getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).markTrapped(err);
			throw err;
		}
		let variant4;
		switch (dataView(_jcoDataViewCacheContext, memory0).getUint8(ret >>> 0, true)) {
			case 0:
				var ptr2 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 4, true) >>> 0;
				var len2 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 8, true);
				if (ptr2 < 0 || len2 < 0 || len2 > 0xfffffff || ptr2 > memory0.buffer.byteLength || len2 > Math.floor((memory0.buffer.byteLength - ptr2) / 1)) throw new WebAssemblyRuntimeError("wasm trap: out of bounds memory access");
				if (ptr2 % 1 !== 0) throw new TypeError(`list pointer [${ptr2}] is not aligned to 1`);
				variant4 = {
					tag: "ok",
					val: new Uint8Array(memory0.buffer, ptr2, len2).slice()
				};
				break;
			case 1:
				var ptr3 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 4, true) >>> 0;
				var len3 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 8, true) >>> 0;
				var buffer3 = memory0.buffer;
				if (ptr3 + len3 * 1 > buffer3.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
				variant4 = {
					tag: "err",
					val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer3, ptr3, len3))
				};
				break;
			default: throw new TypeError("invalid variant discriminant for expected");
		}
		const retCopy = variant4;
		if (_jcoSyncCallFailure !== null) throw _jcoSyncCallFailure.error;
		if (STORE_TRAP.stopped) throw STORE_TRAP.error;
		try {
			postReturn0(ret);
		} catch (err) {
			err = _postReturnTrap(_jcoComponentPostReturnTrapContext, 0, err);
			throw err;
		}
		if (typeof retCopy === "object" && retCopy.tag === "err") throw new ComponentError(retCopy.val);
		return retCopy.val;
	} finally {
		_jcoSyncCallFailure = callerFailure;
	}
}
let exports1BlsVerify;
function blsVerify(arg0, arg1, arg2) {
	const callerFailure = _jcoSyncCallFailure;
	_jcoSyncCallFailure = null;
	try {
		getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).throwIfTrapped();
		var val0 = arg0;
		var len0 = Array.isArray(val0) ? val0.length : val0.byteLength;
		var ptr0 = realloc0(0, 0, 1, len0 * 1);
		ptr0 >>>= 0;
		{
			const remaining = memory0.buffer.byteLength - ptr0;
			if (remaining < 0 || len0 > remaining) throw new WebAssemblyRuntimeError("realloc return: beyond end of memory");
		}
		let valData0;
		const valLenBytes0 = len0 * 1;
		if (Array.isArray(val0)) {
			let offset = 0;
			const dv0 = new DataView(memory0.buffer);
			for (const v of val0) {
				_requireValidNumericPrimitive("u8", v);
				dv0.setUint8(ptr0 + offset, v, true);
				offset += 1;
			}
		} else {
			valData0 = new Uint8Array(val0.buffer || val0, val0.byteOffset, valLenBytes0);
			new Uint8Array(memory0.buffer, ptr0, valLenBytes0).set(valData0);
		}
		var val1 = arg1;
		var len1 = Array.isArray(val1) ? val1.length : val1.byteLength;
		var ptr1 = realloc0(0, 0, 1, len1 * 1);
		ptr1 >>>= 0;
		{
			const remaining = memory0.buffer.byteLength - ptr1;
			if (remaining < 0 || len1 > remaining) throw new WebAssemblyRuntimeError("realloc return: beyond end of memory");
		}
		let valData1;
		const valLenBytes1 = len1 * 1;
		if (Array.isArray(val1)) {
			let offset = 0;
			const dv1 = new DataView(memory0.buffer);
			for (const v of val1) {
				_requireValidNumericPrimitive("u8", v);
				dv1.setUint8(ptr1 + offset, v, true);
				offset += 1;
			}
		} else {
			valData1 = new Uint8Array(val1.buffer || val1, val1.byteOffset, valLenBytes1);
			new Uint8Array(memory0.buffer, ptr1, valLenBytes1).set(valData1);
		}
		var val2 = arg2;
		var len2 = Array.isArray(val2) ? val2.length : val2.byteLength;
		var ptr2 = realloc0(0, 0, 1, len2 * 1);
		ptr2 >>>= 0;
		{
			const remaining = memory0.buffer.byteLength - ptr2;
			if (remaining < 0 || len2 > remaining) throw new WebAssemblyRuntimeError("realloc return: beyond end of memory");
		}
		let valData2;
		const valLenBytes2 = len2 * 1;
		if (Array.isArray(val2)) {
			let offset = 0;
			const dv2 = new DataView(memory0.buffer);
			for (const v of val2) {
				_requireValidNumericPrimitive("u8", v);
				dv2.setUint8(ptr2 + offset, v, true);
				offset += 1;
			}
		} else {
			valData2 = new Uint8Array(val2.buffer || val2, val2.byteOffset, valLenBytes2);
			new Uint8Array(memory0.buffer, ptr2, valLenBytes2).set(valData2);
		}
		let ret;
		try {
			ret = exports1BlsVerify(ptr0, len0, ptr1, len1, ptr2, len2);
		} catch (err) {
			if (typeof WebAssembly.Exception === "function" && err instanceof WebAssembly.Exception) err = new WebAssemblyRuntimeError("wasm trap: uncaught exception propagated out of component", { cause: err });
			getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).markTrapped(err);
			throw err;
		}
		let variant4;
		switch (dataView(_jcoDataViewCacheContext, memory0).getUint8(ret >>> 0, true)) {
			case 0:
				variant4 = {
					tag: "ok",
					val: dataView(_jcoDataViewCacheContext, memory0).getUint8((ret >>> 0) + 4, true) !== 0
				};
				break;
			case 1:
				var ptr3 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 4, true) >>> 0;
				var len3 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 8, true) >>> 0;
				var buffer3 = memory0.buffer;
				if (ptr3 + len3 * 1 > buffer3.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
				variant4 = {
					tag: "err",
					val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer3, ptr3, len3))
				};
				break;
			default: throw new TypeError("invalid variant discriminant for expected");
		}
		const retCopy = variant4;
		if (_jcoSyncCallFailure !== null) throw _jcoSyncCallFailure.error;
		if (STORE_TRAP.stopped) throw STORE_TRAP.error;
		try {
			postReturn1(ret);
		} catch (err) {
			err = _postReturnTrap(_jcoComponentPostReturnTrapContext, 0, err);
			throw err;
		}
		if (typeof retCopy === "object" && retCopy.tag === "err") throw new ComponentError(retCopy.val);
		return retCopy.val;
	} finally {
		_jcoSyncCallFailure = callerFailure;
	}
}
let exports1AggregateSigningMessage;
function aggregateSigningMessage(arg0, arg1, arg2, arg3) {
	const callerFailure = _jcoSyncCallFailure;
	_jcoSyncCallFailure = null;
	try {
		getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).throwIfTrapped();
		var encodeRes = _utf8AllocateAndEncode(TEXT_ENCODER_UTF8, arg0, realloc0, memory0);
		var ptr0 = encodeRes.ptr;
		var len0 = encodeRes.len;
		var encodeRes = _utf8AllocateAndEncode(TEXT_ENCODER_UTF8, arg3, realloc0, memory0);
		var ptr1 = encodeRes.ptr;
		var len1 = encodeRes.len;
		let ret;
		try {
			ret = exports1AggregateSigningMessage(ptr0, len0, toUint64(_jcoStrictNumericContext, arg1), arg2 ? 1 : 0, ptr1, len1);
		} catch (err) {
			if (typeof WebAssembly.Exception === "function" && err instanceof WebAssembly.Exception) err = new WebAssemblyRuntimeError("wasm trap: uncaught exception propagated out of component", { cause: err });
			getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).markTrapped(err);
			throw err;
		}
		let variant4;
		switch (dataView(_jcoDataViewCacheContext, memory0).getUint8(ret >>> 0, true)) {
			case 0:
				var ptr2 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 4, true) >>> 0;
				var len2 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 8, true);
				if (ptr2 < 0 || len2 < 0 || len2 > 0xfffffff || ptr2 > memory0.buffer.byteLength || len2 > Math.floor((memory0.buffer.byteLength - ptr2) / 1)) throw new WebAssemblyRuntimeError("wasm trap: out of bounds memory access");
				if (ptr2 % 1 !== 0) throw new TypeError(`list pointer [${ptr2}] is not aligned to 1`);
				variant4 = {
					tag: "ok",
					val: new Uint8Array(memory0.buffer, ptr2, len2).slice()
				};
				break;
			case 1:
				var ptr3 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 4, true) >>> 0;
				var len3 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 8, true) >>> 0;
				var buffer3 = memory0.buffer;
				if (ptr3 + len3 * 1 > buffer3.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
				variant4 = {
					tag: "err",
					val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer3, ptr3, len3))
				};
				break;
			default: throw new TypeError("invalid variant discriminant for expected");
		}
		const retCopy = variant4;
		if (_jcoSyncCallFailure !== null) throw _jcoSyncCallFailure.error;
		if (STORE_TRAP.stopped) throw STORE_TRAP.error;
		try {
			postReturn0(ret);
		} catch (err) {
			err = _postReturnTrap(_jcoComponentPostReturnTrapContext, 0, err);
			throw err;
		}
		if (typeof retCopy === "object" && retCopy.tag === "err") throw new ComponentError(retCopy.val);
		return retCopy.val;
	} finally {
		_jcoSyncCallFailure = callerFailure;
	}
}
let exports1BlsAggregateSignatures;
function blsAggregateSignatures(arg0) {
	const callerFailure = _jcoSyncCallFailure;
	_jcoSyncCallFailure = null;
	try {
		getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).throwIfTrapped();
		var vec1 = arg0;
		var len1 = vec1.length;
		var result1 = realloc0(0, 0, 4, len1 * 8);
		result1 >>>= 0;
		if (result1 % 4 !== 0) throw new WebAssemblyRuntimeError("realloc return: result not aligned");
		{
			const remaining = memory0.buffer.byteLength - result1;
			if (remaining < 0 || len1 > Math.floor(remaining / 8)) throw new WebAssemblyRuntimeError("realloc return: beyond end of memory");
		}
		if (result1 < 0 || len1 < 0 || len1 > 33554431 || result1 > memory0.buffer.byteLength || len1 > Math.floor((memory0.buffer.byteLength - result1) / 8)) throw new WebAssemblyRuntimeError("wasm trap: out of bounds memory access");
		for (let i = 0; i < len1; i++) {
			const e = vec1[i];
			const base = result1 + i * 8;
			var val0 = e;
			var len0 = Array.isArray(val0) ? val0.length : val0.byteLength;
			var ptr0 = realloc0(0, 0, 1, len0 * 1);
			ptr0 >>>= 0;
			{
				const remaining = memory0.buffer.byteLength - ptr0;
				if (remaining < 0 || len0 > remaining) throw new WebAssemblyRuntimeError("realloc return: beyond end of memory");
			}
			let valData0;
			const valLenBytes0 = len0 * 1;
			if (Array.isArray(val0)) {
				let offset = 0;
				const dv0 = new DataView(memory0.buffer);
				for (const v of val0) {
					_requireValidNumericPrimitive("u8", v);
					dv0.setUint8(ptr0 + offset, v, true);
					offset += 1;
				}
			} else {
				valData0 = new Uint8Array(val0.buffer || val0, val0.byteOffset, valLenBytes0);
				new Uint8Array(memory0.buffer, ptr0, valLenBytes0).set(valData0);
			}
			dataView(_jcoDataViewCacheContext, memory0).setUint32(base + 4, len0, true);
			dataView(_jcoDataViewCacheContext, memory0).setUint32(base + 0, ptr0, true);
		}
		let ret;
		try {
			ret = exports1BlsAggregateSignatures(result1, len1);
		} catch (err) {
			if (typeof WebAssembly.Exception === "function" && err instanceof WebAssembly.Exception) err = new WebAssemblyRuntimeError("wasm trap: uncaught exception propagated out of component", { cause: err });
			getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).markTrapped(err);
			throw err;
		}
		let variant4;
		switch (dataView(_jcoDataViewCacheContext, memory0).getUint8(ret >>> 0, true)) {
			case 0:
				var ptr2 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 4, true) >>> 0;
				var len2 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 8, true);
				if (ptr2 < 0 || len2 < 0 || len2 > 0xfffffff || ptr2 > memory0.buffer.byteLength || len2 > Math.floor((memory0.buffer.byteLength - ptr2) / 1)) throw new WebAssemblyRuntimeError("wasm trap: out of bounds memory access");
				if (ptr2 % 1 !== 0) throw new TypeError(`list pointer [${ptr2}] is not aligned to 1`);
				variant4 = {
					tag: "ok",
					val: new Uint8Array(memory0.buffer, ptr2, len2).slice()
				};
				break;
			case 1:
				var ptr3 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 4, true) >>> 0;
				var len3 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 8, true) >>> 0;
				var buffer3 = memory0.buffer;
				if (ptr3 + len3 * 1 > buffer3.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
				variant4 = {
					tag: "err",
					val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer3, ptr3, len3))
				};
				break;
			default: throw new TypeError("invalid variant discriminant for expected");
		}
		const retCopy = variant4;
		if (_jcoSyncCallFailure !== null) throw _jcoSyncCallFailure.error;
		if (STORE_TRAP.stopped) throw STORE_TRAP.error;
		try {
			postReturn0(ret);
		} catch (err) {
			err = _postReturnTrap(_jcoComponentPostReturnTrapContext, 0, err);
			throw err;
		}
		if (typeof retCopy === "object" && retCopy.tag === "err") throw new ComponentError(retCopy.val);
		return retCopy.val;
	} finally {
		_jcoSyncCallFailure = callerFailure;
	}
}
let exports1ValidateWit;
function validateWit(arg0) {
	const callerFailure = _jcoSyncCallFailure;
	_jcoSyncCallFailure = null;
	try {
		getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).throwIfTrapped();
		var encodeRes = _utf8AllocateAndEncode(TEXT_ENCODER_UTF8, arg0, realloc0, memory0);
		var ptr0 = encodeRes.ptr;
		var len0 = encodeRes.len;
		let ret;
		try {
			ret = exports1ValidateWit(ptr0, len0);
		} catch (err) {
			if (typeof WebAssembly.Exception === "function" && err instanceof WebAssembly.Exception) err = new WebAssemblyRuntimeError("wasm trap: uncaught exception propagated out of component", { cause: err });
			getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).markTrapped(err);
			throw err;
		}
		let variant5;
		switch (dataView(_jcoDataViewCacheContext, memory0).getUint8(ret >>> 0, true)) {
			case 0:
				variant5 = { tag: "ok" };
				break;
			case 1:
				var ptr1 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 4, true) >>> 0;
				var len1 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 8, true) >>> 0;
				var buffer1 = memory0.buffer;
				if (ptr1 + len1 * 1 > buffer1.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
				variant5 = {
					tag: "parse-error",
					val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer1, ptr1, len1))
				};
				break;
			case 2:
				var len4 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 8, true);
				var base4 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 4, true) >>> 0;
				if (base4 < 0 || len4 < 0 || len4 > 0xffffff || base4 > memory0.buffer.byteLength || len4 > Math.floor((memory0.buffer.byteLength - base4) / 16)) throw new WebAssemblyRuntimeError("wasm trap: out of bounds memory access");
				if (base4 % 4 !== 0) throw new TypeError(`list pointer [${base4}] is not aligned to 4`);
				var result4 = [];
				for (let i = 0; i < len4; i++) {
					const base = base4 + i * 16;
					var ptr2 = dataView(_jcoDataViewCacheContext, memory0).getUint32(base + 0, true) >>> 0;
					var len2 = dataView(_jcoDataViewCacheContext, memory0).getUint32(base + 4, true) >>> 0;
					var buffer2 = memory0.buffer;
					if (ptr2 + len2 * 1 > buffer2.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
					var result2 = _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer2, ptr2, len2));
					var ptr3 = dataView(_jcoDataViewCacheContext, memory0).getUint32(base + 8, true) >>> 0;
					var len3 = dataView(_jcoDataViewCacheContext, memory0).getUint32(base + 12, true) >>> 0;
					var buffer3 = memory0.buffer;
					if (ptr3 + len3 * 1 > buffer3.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
					var result3 = _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer3, ptr3, len3));
					result4.push({
						message: result2,
						location: result3
					});
				}
				variant5 = {
					tag: "validation-errors",
					val: result4
				};
				break;
			default: throw new TypeError("invalid variant discriminant for ValidationResult");
		}
		if (_jcoSyncCallFailure !== null) throw _jcoSyncCallFailure.error;
		if (STORE_TRAP.stopped) throw STORE_TRAP.error;
		const retCopy = variant5;
		try {
			postReturn2(ret);
		} catch (err) {
			err = _postReturnTrap(_jcoComponentPostReturnTrapContext, 0, err);
			throw err;
		}
		return retCopy;
	} finally {
		_jcoSyncCallFailure = callerFailure;
	}
}
let witCodecConstructorWit;
class Wit {
	static {
		Object.setPrototypeOf(this.prototype, null);
		Object.setPrototypeOf(this, null);
	}
	constructor(arg0) {
		const callerFailure = _jcoSyncCallFailure;
		_jcoSyncCallFailure = null;
		try {
			getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).throwIfTrapped();
			var encodeRes = _utf8AllocateAndEncode(TEXT_ENCODER_UTF8, arg0, realloc0, memory0);
			var ptr0 = encodeRes.ptr;
			var len0 = encodeRes.len;
			let ret;
			try {
				ret = witCodecConstructorWit(ptr0, len0);
			} catch (err) {
				if (typeof WebAssembly.Exception === "function" && err instanceof WebAssembly.Exception) err = new WebAssemblyRuntimeError("wasm trap: uncaught exception propagated out of component", { cause: err });
				getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).markTrapped(err);
				throw err;
			}
			var handle2 = ret;
			var handle2Entry = rscTableGet(_jcoResourceTableGetContext, handleTable0, handle2);
			if (!handle2Entry.own) throw new WebAssemblyRuntimeError("cannot lift a borrow handle as own");
			if (handle2Entry.scope !== 0) throw new WebAssemblyRuntimeError("cannot remove owned resource while borrowed");
			var rsc1 = new.target === Wit ? this : Object.create(Wit.prototype);
			Object.defineProperty(rsc1, symbolRscHandle, {
				writable: true,
				value: handle2
			});
			finalizationRegistry0.register(rsc1, handle2, rsc1);
			Object.defineProperty(rsc1, symbolDispose, {
				writable: true,
				value: function() {
					finalizationRegistry0.unregister(rsc1);
					const handleEntry = rscTableRemove(_jcoResourceRemoveContext, handleTable0, handle2);
					rsc1[symbolDispose] = emptyFunc;
					rsc1[symbolRscHandle] = void 0;
					if (!STORE_TRAP.stopped) exports0["0"](handleEntry.rep);
				}
			});
			if (_jcoSyncCallFailure !== null) throw _jcoSyncCallFailure.error;
			if (STORE_TRAP.stopped) throw STORE_TRAP.error;
			return rsc1;
		} finally {
			_jcoSyncCallFailure = callerFailure;
		}
	}
}
let witCodecMethodWitEncodeCall;
Wit.prototype.encodeCall = function encodeCall(arg1, arg2) {
	const callerFailure = _jcoSyncCallFailure;
	_jcoSyncCallFailure = null;
	try {
		getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).throwIfTrapped();
		if (!(this instanceof Wit)) throw new TypeError("Resource error: Not a valid \"Wit\" resource.");
		var handle1 = this[symbolRscHandle];
		if (!handle1 || !(handleTable0[handle1 * 2 + 1] >= T_OWN)) throw new TypeError("Resource error: Not a valid \"Wit\" resource.");
		var handle0 = handleTable0[handle1 * 2 + 1] - T_OWN;
		var encodeRes = _utf8AllocateAndEncode(TEXT_ENCODER_UTF8, arg1, realloc0, memory0);
		var ptr2 = encodeRes.ptr;
		var len2 = encodeRes.len;
		var encodeRes = _utf8AllocateAndEncode(TEXT_ENCODER_UTF8, arg2, realloc0, memory0);
		var ptr3 = encodeRes.ptr;
		var len3 = encodeRes.len;
		let ret;
		try {
			ret = witCodecMethodWitEncodeCall(handle0, ptr2, len2, ptr3, len3);
		} catch (err) {
			if (typeof WebAssembly.Exception === "function" && err instanceof WebAssembly.Exception) err = new WebAssemblyRuntimeError("wasm trap: uncaught exception propagated out of component", { cause: err });
			getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).markTrapped(err);
			throw err;
		}
		let variant6;
		switch (dataView(_jcoDataViewCacheContext, memory0).getUint8(ret >>> 0, true)) {
			case 0:
				var ptr4 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 4, true) >>> 0;
				var len4 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 8, true) >>> 0;
				var buffer4 = memory0.buffer;
				if (ptr4 + len4 * 1 > buffer4.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
				variant6 = {
					tag: "ok",
					val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer4, ptr4, len4))
				};
				break;
			case 1:
				var ptr5 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 4, true) >>> 0;
				var len5 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 8, true) >>> 0;
				var buffer5 = memory0.buffer;
				if (ptr5 + len5 * 1 > buffer5.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
				variant6 = {
					tag: "err",
					val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer5, ptr5, len5))
				};
				break;
			default: throw new TypeError("invalid variant discriminant for expected");
		}
		const retCopy = variant6;
		if (_jcoSyncCallFailure !== null) throw _jcoSyncCallFailure.error;
		if (STORE_TRAP.stopped) throw STORE_TRAP.error;
		try {
			postReturn0(ret);
		} catch (err) {
			err = _postReturnTrap(_jcoComponentPostReturnTrapContext, 0, err);
			throw err;
		}
		if (typeof retCopy === "object" && retCopy.tag === "err") throw new ComponentError(retCopy.val);
		return retCopy.val;
	} finally {
		_jcoSyncCallFailure = callerFailure;
	}
};
let witCodecMethodWitDecodeResult;
Wit.prototype.decodeResult = function decodeResult(arg1, arg2) {
	const callerFailure = _jcoSyncCallFailure;
	_jcoSyncCallFailure = null;
	try {
		getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).throwIfTrapped();
		if (!(this instanceof Wit)) throw new TypeError("Resource error: Not a valid \"Wit\" resource.");
		var handle1 = this[symbolRscHandle];
		if (!handle1 || !(handleTable0[handle1 * 2 + 1] >= T_OWN)) throw new TypeError("Resource error: Not a valid \"Wit\" resource.");
		var handle0 = handleTable0[handle1 * 2 + 1] - T_OWN;
		var encodeRes = _utf8AllocateAndEncode(TEXT_ENCODER_UTF8, arg1, realloc0, memory0);
		var ptr2 = encodeRes.ptr;
		var len2 = encodeRes.len;
		var encodeRes = _utf8AllocateAndEncode(TEXT_ENCODER_UTF8, arg2, realloc0, memory0);
		var ptr3 = encodeRes.ptr;
		var len3 = encodeRes.len;
		let ret;
		try {
			ret = witCodecMethodWitDecodeResult(handle0, ptr2, len2, ptr3, len3);
		} catch (err) {
			if (typeof WebAssembly.Exception === "function" && err instanceof WebAssembly.Exception) err = new WebAssemblyRuntimeError("wasm trap: uncaught exception propagated out of component", { cause: err });
			getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).markTrapped(err);
			throw err;
		}
		let variant6;
		switch (dataView(_jcoDataViewCacheContext, memory0).getUint8(ret >>> 0, true)) {
			case 0:
				var ptr4 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 4, true) >>> 0;
				var len4 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 8, true) >>> 0;
				var buffer4 = memory0.buffer;
				if (ptr4 + len4 * 1 > buffer4.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
				variant6 = {
					tag: "ok",
					val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer4, ptr4, len4))
				};
				break;
			case 1:
				var ptr5 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 4, true) >>> 0;
				var len5 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 8, true) >>> 0;
				var buffer5 = memory0.buffer;
				if (ptr5 + len5 * 1 > buffer5.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
				variant6 = {
					tag: "err",
					val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer5, ptr5, len5))
				};
				break;
			default: throw new TypeError("invalid variant discriminant for expected");
		}
		const retCopy = variant6;
		if (_jcoSyncCallFailure !== null) throw _jcoSyncCallFailure.error;
		if (STORE_TRAP.stopped) throw STORE_TRAP.error;
		try {
			postReturn0(ret);
		} catch (err) {
			err = _postReturnTrap(_jcoComponentPostReturnTrapContext, 0, err);
			throw err;
		}
		if (typeof retCopy === "object" && retCopy.tag === "err") throw new ComponentError(retCopy.val);
		return retCopy.val;
	} finally {
		_jcoSyncCallFailure = callerFailure;
	}
};
let witCodecMethodWitParse;
Wit.prototype.parse = function parse() {
	const callerFailure = _jcoSyncCallFailure;
	_jcoSyncCallFailure = null;
	try {
		getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).throwIfTrapped();
		if (!(this instanceof Wit)) throw new TypeError("Resource error: Not a valid \"Wit\" resource.");
		var handle1 = this[symbolRscHandle];
		if (!handle1 || !(handleTable0[handle1 * 2 + 1] >= T_OWN)) throw new TypeError("Resource error: Not a valid \"Wit\" resource.");
		var handle0 = handleTable0[handle1 * 2 + 1] - T_OWN;
		let ret;
		try {
			ret = witCodecMethodWitParse(handle0);
		} catch (err) {
			if (typeof WebAssembly.Exception === "function" && err instanceof WebAssembly.Exception) err = new WebAssemblyRuntimeError("wasm trap: uncaught exception propagated out of component", { cause: err });
			getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).markTrapped(err);
			throw err;
		}
		let variant4;
		switch (dataView(_jcoDataViewCacheContext, memory0).getUint8(ret >>> 0, true)) {
			case 0:
				var ptr2 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 4, true) >>> 0;
				var len2 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 8, true) >>> 0;
				var buffer2 = memory0.buffer;
				if (ptr2 + len2 * 1 > buffer2.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
				variant4 = {
					tag: "ok",
					val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer2, ptr2, len2))
				};
				break;
			case 1:
				var ptr3 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 4, true) >>> 0;
				var len3 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 8, true) >>> 0;
				var buffer3 = memory0.buffer;
				if (ptr3 + len3 * 1 > buffer3.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
				variant4 = {
					tag: "err",
					val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer3, ptr3, len3))
				};
				break;
			default: throw new TypeError("invalid variant discriminant for expected");
		}
		const retCopy = variant4;
		if (_jcoSyncCallFailure !== null) throw _jcoSyncCallFailure.error;
		if (STORE_TRAP.stopped) throw STORE_TRAP.error;
		try {
			postReturn0(ret);
		} catch (err) {
			err = _postReturnTrap(_jcoComponentPostReturnTrapContext, 0, err);
			throw err;
		}
		if (typeof retCopy === "object" && retCopy.tag === "err") throw new ComponentError(retCopy.val);
		return retCopy.val;
	} finally {
		_jcoSyncCallFailure = callerFailure;
	}
};
let numericsU64ToInteger;
function u64ToInteger(arg0) {
	const callerFailure = _jcoSyncCallFailure;
	_jcoSyncCallFailure = null;
	try {
		getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).throwIfTrapped();
		let ret;
		try {
			ret = numericsU64ToInteger(toUint64(_jcoStrictNumericContext, arg0));
		} catch (err) {
			if (typeof WebAssembly.Exception === "function" && err instanceof WebAssembly.Exception) err = new WebAssemblyRuntimeError("wasm trap: uncaught exception propagated out of component", { cause: err });
			getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).markTrapped(err);
			throw err;
		}
		let enum0;
		switch (dataView(_jcoDataViewCacheContext, memory0).getUint8((ret >>> 0) + 32, true)) {
			case 0:
				enum0 = "plus";
				break;
			case 1:
				enum0 = "minus";
				break;
			default: throw new TypeError("invalid discriminant specified for Sign");
		}
		const taskResult1 = {
			r0: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64(ret >>> 0, true))),
			r1: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 8, true))),
			r2: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 16, true))),
			r3: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 24, true))),
			sign: enum0
		};
		if (_jcoSyncCallFailure !== null) throw _jcoSyncCallFailure.error;
		if (STORE_TRAP.stopped) throw STORE_TRAP.error;
		return taskResult1;
	} finally {
		_jcoSyncCallFailure = callerFailure;
	}
}
let numericsS64ToInteger;
function s64ToInteger(arg0) {
	const callerFailure = _jcoSyncCallFailure;
	_jcoSyncCallFailure = null;
	try {
		getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).throwIfTrapped();
		let ret;
		try {
			ret = numericsS64ToInteger(toInt64(_jcoStrictNumericContext, arg0));
		} catch (err) {
			if (typeof WebAssembly.Exception === "function" && err instanceof WebAssembly.Exception) err = new WebAssemblyRuntimeError("wasm trap: uncaught exception propagated out of component", { cause: err });
			getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).markTrapped(err);
			throw err;
		}
		let enum0;
		switch (dataView(_jcoDataViewCacheContext, memory0).getUint8((ret >>> 0) + 32, true)) {
			case 0:
				enum0 = "plus";
				break;
			case 1:
				enum0 = "minus";
				break;
			default: throw new TypeError("invalid discriminant specified for Sign");
		}
		const taskResult1 = {
			r0: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64(ret >>> 0, true))),
			r1: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 8, true))),
			r2: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 16, true))),
			r3: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 24, true))),
			sign: enum0
		};
		if (_jcoSyncCallFailure !== null) throw _jcoSyncCallFailure.error;
		if (STORE_TRAP.stopped) throw STORE_TRAP.error;
		return taskResult1;
	} finally {
		_jcoSyncCallFailure = callerFailure;
	}
}
let numericsStringToInteger;
function stringToInteger(arg0) {
	const callerFailure = _jcoSyncCallFailure;
	_jcoSyncCallFailure = null;
	try {
		getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).throwIfTrapped();
		var encodeRes = _utf8AllocateAndEncode(TEXT_ENCODER_UTF8, arg0, realloc0, memory0);
		var ptr0 = encodeRes.ptr;
		var len0 = encodeRes.len;
		let ret;
		try {
			ret = numericsStringToInteger(ptr0, len0);
		} catch (err) {
			if (typeof WebAssembly.Exception === "function" && err instanceof WebAssembly.Exception) err = new WebAssemblyRuntimeError("wasm trap: uncaught exception propagated out of component", { cause: err });
			getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).markTrapped(err);
			throw err;
		}
		let variant8;
		switch (dataView(_jcoDataViewCacheContext, memory0).getUint8(ret >>> 0, true)) {
			case 0: {
				let enum1;
				switch (dataView(_jcoDataViewCacheContext, memory0).getUint8((ret >>> 0) + 40, true)) {
					case 0:
						enum1 = "plus";
						break;
					case 1:
						enum1 = "minus";
						break;
					default: throw new TypeError("invalid discriminant specified for Sign");
				}
				variant8 = {
					tag: "ok",
					val: {
						r0: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 8, true))),
						r1: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 16, true))),
						r2: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 24, true))),
						r3: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 32, true))),
						sign: enum1
					}
				};
				break;
			}
			case 1: {
				let variant7;
				switch (dataView(_jcoDataViewCacheContext, memory0).getUint8((ret >>> 0) + 8, true)) {
					case 0:
						var ptr2 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len2 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer2 = memory0.buffer;
						if (ptr2 + len2 * 1 > buffer2.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant7 = {
							tag: "message",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer2, ptr2, len2))
						};
						break;
					case 1:
						var ptr3 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len3 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer3 = memory0.buffer;
						if (ptr3 + len3 * 1 > buffer3.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant7 = {
							tag: "overflow",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer3, ptr3, len3))
						};
						break;
					case 2:
						var ptr4 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len4 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer4 = memory0.buffer;
						if (ptr4 + len4 * 1 > buffer4.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant7 = {
							tag: "div-by-zero",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer4, ptr4, len4))
						};
						break;
					case 3:
						var ptr5 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len5 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer5 = memory0.buffer;
						if (ptr5 + len5 * 1 > buffer5.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant7 = {
							tag: "syntax",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer5, ptr5, len5))
						};
						break;
					case 4:
						var ptr6 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len6 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer6 = memory0.buffer;
						if (ptr6 + len6 * 1 > buffer6.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant7 = {
							tag: "validation",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer6, ptr6, len6))
						};
						break;
					default: throw new TypeError("invalid variant discriminant for NumericsError");
				}
				variant8 = {
					tag: "err",
					val: variant7
				};
				break;
			}
			default: throw new TypeError("invalid variant discriminant for expected");
		}
		const retCopy = variant8;
		if (_jcoSyncCallFailure !== null) throw _jcoSyncCallFailure.error;
		if (STORE_TRAP.stopped) throw STORE_TRAP.error;
		try {
			postReturn3(ret);
		} catch (err) {
			err = _postReturnTrap(_jcoComponentPostReturnTrapContext, 0, err);
			throw err;
		}
		if (typeof retCopy === "object" && retCopy.tag === "err") throw new ComponentError(retCopy.val);
		return retCopy.val;
	} finally {
		_jcoSyncCallFailure = callerFailure;
	}
}
let numericsIntegerToString;
function integerToString(arg0) {
	const callerFailure = _jcoSyncCallFailure;
	_jcoSyncCallFailure = null;
	try {
		getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).throwIfTrapped();
		var { r0: v0_0, r1: v0_1, r2: v0_2, r3: v0_3, sign: v0_4 } = arg0;
		var val1 = v0_4;
		let enum1;
		switch (val1) {
			case "plus":
				enum1 = 0;
				break;
			case "minus":
				enum1 = 1;
				break;
			default:
				if (v0_4 instanceof Error) console.error(v0_4);
				throw new TypeError(`"${val1}" is not one of the cases of sign`);
		}
		let ret;
		try {
			ret = numericsIntegerToString(toUint64(_jcoStrictNumericContext, v0_0), toUint64(_jcoStrictNumericContext, v0_1), toUint64(_jcoStrictNumericContext, v0_2), toUint64(_jcoStrictNumericContext, v0_3), enum1);
		} catch (err) {
			if (typeof WebAssembly.Exception === "function" && err instanceof WebAssembly.Exception) err = new WebAssemblyRuntimeError("wasm trap: uncaught exception propagated out of component", { cause: err });
			getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).markTrapped(err);
			throw err;
		}
		var ptr2 = dataView(_jcoDataViewCacheContext, memory0).getUint32(ret >>> 0, true) >>> 0;
		var len2 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 4, true) >>> 0;
		var buffer2 = memory0.buffer;
		if (ptr2 + len2 * 1 > buffer2.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
		var result2 = _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer2, ptr2, len2));
		if (_jcoSyncCallFailure !== null) throw _jcoSyncCallFailure.error;
		if (STORE_TRAP.stopped) throw STORE_TRAP.error;
		const retCopy = result2;
		try {
			postReturn4(ret);
		} catch (err) {
			err = _postReturnTrap(_jcoComponentPostReturnTrapContext, 0, err);
			throw err;
		}
		return retCopy;
	} finally {
		_jcoSyncCallFailure = callerFailure;
	}
}
let numericsEqInteger;
function eqInteger(arg0, arg1) {
	const callerFailure = _jcoSyncCallFailure;
	_jcoSyncCallFailure = null;
	try {
		getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).throwIfTrapped();
		var { r0: v0_0, r1: v0_1, r2: v0_2, r3: v0_3, sign: v0_4 } = arg0;
		var val1 = v0_4;
		let enum1;
		switch (val1) {
			case "plus":
				enum1 = 0;
				break;
			case "minus":
				enum1 = 1;
				break;
			default:
				if (v0_4 instanceof Error) console.error(v0_4);
				throw new TypeError(`"${val1}" is not one of the cases of sign`);
		}
		var { r0: v2_0, r1: v2_1, r2: v2_2, r3: v2_3, sign: v2_4 } = arg1;
		var val3 = v2_4;
		let enum3;
		switch (val3) {
			case "plus":
				enum3 = 0;
				break;
			case "minus":
				enum3 = 1;
				break;
			default:
				if (v2_4 instanceof Error) console.error(v2_4);
				throw new TypeError(`"${val3}" is not one of the cases of sign`);
		}
		let ret;
		try {
			ret = numericsEqInteger(toUint64(_jcoStrictNumericContext, v0_0), toUint64(_jcoStrictNumericContext, v0_1), toUint64(_jcoStrictNumericContext, v0_2), toUint64(_jcoStrictNumericContext, v0_3), enum1, toUint64(_jcoStrictNumericContext, v2_0), toUint64(_jcoStrictNumericContext, v2_1), toUint64(_jcoStrictNumericContext, v2_2), toUint64(_jcoStrictNumericContext, v2_3), enum3);
		} catch (err) {
			if (typeof WebAssembly.Exception === "function" && err instanceof WebAssembly.Exception) err = new WebAssemblyRuntimeError("wasm trap: uncaught exception propagated out of component", { cause: err });
			getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).markTrapped(err);
			throw err;
		}
		const taskResult4 = ret !== 0;
		if (_jcoSyncCallFailure !== null) throw _jcoSyncCallFailure.error;
		if (STORE_TRAP.stopped) throw STORE_TRAP.error;
		return taskResult4;
	} finally {
		_jcoSyncCallFailure = callerFailure;
	}
}
let numericsCmpInteger;
function cmpInteger(arg0, arg1) {
	const callerFailure = _jcoSyncCallFailure;
	_jcoSyncCallFailure = null;
	try {
		getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).throwIfTrapped();
		var { r0: v0_0, r1: v0_1, r2: v0_2, r3: v0_3, sign: v0_4 } = arg0;
		var val1 = v0_4;
		let enum1;
		switch (val1) {
			case "plus":
				enum1 = 0;
				break;
			case "minus":
				enum1 = 1;
				break;
			default:
				if (v0_4 instanceof Error) console.error(v0_4);
				throw new TypeError(`"${val1}" is not one of the cases of sign`);
		}
		var { r0: v2_0, r1: v2_1, r2: v2_2, r3: v2_3, sign: v2_4 } = arg1;
		var val3 = v2_4;
		let enum3;
		switch (val3) {
			case "plus":
				enum3 = 0;
				break;
			case "minus":
				enum3 = 1;
				break;
			default:
				if (v2_4 instanceof Error) console.error(v2_4);
				throw new TypeError(`"${val3}" is not one of the cases of sign`);
		}
		let ret;
		try {
			ret = numericsCmpInteger(toUint64(_jcoStrictNumericContext, v0_0), toUint64(_jcoStrictNumericContext, v0_1), toUint64(_jcoStrictNumericContext, v0_2), toUint64(_jcoStrictNumericContext, v0_3), enum1, toUint64(_jcoStrictNumericContext, v2_0), toUint64(_jcoStrictNumericContext, v2_1), toUint64(_jcoStrictNumericContext, v2_2), toUint64(_jcoStrictNumericContext, v2_3), enum3);
		} catch (err) {
			if (typeof WebAssembly.Exception === "function" && err instanceof WebAssembly.Exception) err = new WebAssemblyRuntimeError("wasm trap: uncaught exception propagated out of component", { cause: err });
			getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).markTrapped(err);
			throw err;
		}
		let enum4;
		switch (ret) {
			case 0:
				enum4 = "less";
				break;
			case 1:
				enum4 = "equal";
				break;
			case 2:
				enum4 = "greater";
				break;
			default: throw new TypeError("invalid discriminant specified for Ordering");
		}
		if (_jcoSyncCallFailure !== null) throw _jcoSyncCallFailure.error;
		if (STORE_TRAP.stopped) throw STORE_TRAP.error;
		return enum4;
	} finally {
		_jcoSyncCallFailure = callerFailure;
	}
}
let numericsAddInteger;
function addInteger(arg0, arg1) {
	const callerFailure = _jcoSyncCallFailure;
	_jcoSyncCallFailure = null;
	try {
		getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).throwIfTrapped();
		var { r0: v0_0, r1: v0_1, r2: v0_2, r3: v0_3, sign: v0_4 } = arg0;
		var val1 = v0_4;
		let enum1;
		switch (val1) {
			case "plus":
				enum1 = 0;
				break;
			case "minus":
				enum1 = 1;
				break;
			default:
				if (v0_4 instanceof Error) console.error(v0_4);
				throw new TypeError(`"${val1}" is not one of the cases of sign`);
		}
		var { r0: v2_0, r1: v2_1, r2: v2_2, r3: v2_3, sign: v2_4 } = arg1;
		var val3 = v2_4;
		let enum3;
		switch (val3) {
			case "plus":
				enum3 = 0;
				break;
			case "minus":
				enum3 = 1;
				break;
			default:
				if (v2_4 instanceof Error) console.error(v2_4);
				throw new TypeError(`"${val3}" is not one of the cases of sign`);
		}
		let ret;
		try {
			ret = numericsAddInteger(toUint64(_jcoStrictNumericContext, v0_0), toUint64(_jcoStrictNumericContext, v0_1), toUint64(_jcoStrictNumericContext, v0_2), toUint64(_jcoStrictNumericContext, v0_3), enum1, toUint64(_jcoStrictNumericContext, v2_0), toUint64(_jcoStrictNumericContext, v2_1), toUint64(_jcoStrictNumericContext, v2_2), toUint64(_jcoStrictNumericContext, v2_3), enum3);
		} catch (err) {
			if (typeof WebAssembly.Exception === "function" && err instanceof WebAssembly.Exception) err = new WebAssemblyRuntimeError("wasm trap: uncaught exception propagated out of component", { cause: err });
			getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).markTrapped(err);
			throw err;
		}
		let variant11;
		switch (dataView(_jcoDataViewCacheContext, memory0).getUint8(ret >>> 0, true)) {
			case 0: {
				let enum4;
				switch (dataView(_jcoDataViewCacheContext, memory0).getUint8((ret >>> 0) + 40, true)) {
					case 0:
						enum4 = "plus";
						break;
					case 1:
						enum4 = "minus";
						break;
					default: throw new TypeError("invalid discriminant specified for Sign");
				}
				variant11 = {
					tag: "ok",
					val: {
						r0: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 8, true))),
						r1: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 16, true))),
						r2: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 24, true))),
						r3: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 32, true))),
						sign: enum4
					}
				};
				break;
			}
			case 1: {
				let variant10;
				switch (dataView(_jcoDataViewCacheContext, memory0).getUint8((ret >>> 0) + 8, true)) {
					case 0:
						var ptr5 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len5 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer5 = memory0.buffer;
						if (ptr5 + len5 * 1 > buffer5.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant10 = {
							tag: "message",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer5, ptr5, len5))
						};
						break;
					case 1:
						var ptr6 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len6 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer6 = memory0.buffer;
						if (ptr6 + len6 * 1 > buffer6.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant10 = {
							tag: "overflow",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer6, ptr6, len6))
						};
						break;
					case 2:
						var ptr7 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len7 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer7 = memory0.buffer;
						if (ptr7 + len7 * 1 > buffer7.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant10 = {
							tag: "div-by-zero",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer7, ptr7, len7))
						};
						break;
					case 3:
						var ptr8 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len8 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer8 = memory0.buffer;
						if (ptr8 + len8 * 1 > buffer8.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant10 = {
							tag: "syntax",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer8, ptr8, len8))
						};
						break;
					case 4:
						var ptr9 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len9 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer9 = memory0.buffer;
						if (ptr9 + len9 * 1 > buffer9.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant10 = {
							tag: "validation",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer9, ptr9, len9))
						};
						break;
					default: throw new TypeError("invalid variant discriminant for NumericsError");
				}
				variant11 = {
					tag: "err",
					val: variant10
				};
				break;
			}
			default: throw new TypeError("invalid variant discriminant for expected");
		}
		const retCopy = variant11;
		if (_jcoSyncCallFailure !== null) throw _jcoSyncCallFailure.error;
		if (STORE_TRAP.stopped) throw STORE_TRAP.error;
		try {
			postReturn3(ret);
		} catch (err) {
			err = _postReturnTrap(_jcoComponentPostReturnTrapContext, 0, err);
			throw err;
		}
		if (typeof retCopy === "object" && retCopy.tag === "err") throw new ComponentError(retCopy.val);
		return retCopy.val;
	} finally {
		_jcoSyncCallFailure = callerFailure;
	}
}
let numericsSubInteger;
function subInteger(arg0, arg1) {
	const callerFailure = _jcoSyncCallFailure;
	_jcoSyncCallFailure = null;
	try {
		getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).throwIfTrapped();
		var { r0: v0_0, r1: v0_1, r2: v0_2, r3: v0_3, sign: v0_4 } = arg0;
		var val1 = v0_4;
		let enum1;
		switch (val1) {
			case "plus":
				enum1 = 0;
				break;
			case "minus":
				enum1 = 1;
				break;
			default:
				if (v0_4 instanceof Error) console.error(v0_4);
				throw new TypeError(`"${val1}" is not one of the cases of sign`);
		}
		var { r0: v2_0, r1: v2_1, r2: v2_2, r3: v2_3, sign: v2_4 } = arg1;
		var val3 = v2_4;
		let enum3;
		switch (val3) {
			case "plus":
				enum3 = 0;
				break;
			case "minus":
				enum3 = 1;
				break;
			default:
				if (v2_4 instanceof Error) console.error(v2_4);
				throw new TypeError(`"${val3}" is not one of the cases of sign`);
		}
		let ret;
		try {
			ret = numericsSubInteger(toUint64(_jcoStrictNumericContext, v0_0), toUint64(_jcoStrictNumericContext, v0_1), toUint64(_jcoStrictNumericContext, v0_2), toUint64(_jcoStrictNumericContext, v0_3), enum1, toUint64(_jcoStrictNumericContext, v2_0), toUint64(_jcoStrictNumericContext, v2_1), toUint64(_jcoStrictNumericContext, v2_2), toUint64(_jcoStrictNumericContext, v2_3), enum3);
		} catch (err) {
			if (typeof WebAssembly.Exception === "function" && err instanceof WebAssembly.Exception) err = new WebAssemblyRuntimeError("wasm trap: uncaught exception propagated out of component", { cause: err });
			getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).markTrapped(err);
			throw err;
		}
		let variant11;
		switch (dataView(_jcoDataViewCacheContext, memory0).getUint8(ret >>> 0, true)) {
			case 0: {
				let enum4;
				switch (dataView(_jcoDataViewCacheContext, memory0).getUint8((ret >>> 0) + 40, true)) {
					case 0:
						enum4 = "plus";
						break;
					case 1:
						enum4 = "minus";
						break;
					default: throw new TypeError("invalid discriminant specified for Sign");
				}
				variant11 = {
					tag: "ok",
					val: {
						r0: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 8, true))),
						r1: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 16, true))),
						r2: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 24, true))),
						r3: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 32, true))),
						sign: enum4
					}
				};
				break;
			}
			case 1: {
				let variant10;
				switch (dataView(_jcoDataViewCacheContext, memory0).getUint8((ret >>> 0) + 8, true)) {
					case 0:
						var ptr5 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len5 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer5 = memory0.buffer;
						if (ptr5 + len5 * 1 > buffer5.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant10 = {
							tag: "message",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer5, ptr5, len5))
						};
						break;
					case 1:
						var ptr6 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len6 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer6 = memory0.buffer;
						if (ptr6 + len6 * 1 > buffer6.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant10 = {
							tag: "overflow",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer6, ptr6, len6))
						};
						break;
					case 2:
						var ptr7 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len7 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer7 = memory0.buffer;
						if (ptr7 + len7 * 1 > buffer7.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant10 = {
							tag: "div-by-zero",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer7, ptr7, len7))
						};
						break;
					case 3:
						var ptr8 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len8 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer8 = memory0.buffer;
						if (ptr8 + len8 * 1 > buffer8.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant10 = {
							tag: "syntax",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer8, ptr8, len8))
						};
						break;
					case 4:
						var ptr9 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len9 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer9 = memory0.buffer;
						if (ptr9 + len9 * 1 > buffer9.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant10 = {
							tag: "validation",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer9, ptr9, len9))
						};
						break;
					default: throw new TypeError("invalid variant discriminant for NumericsError");
				}
				variant11 = {
					tag: "err",
					val: variant10
				};
				break;
			}
			default: throw new TypeError("invalid variant discriminant for expected");
		}
		const retCopy = variant11;
		if (_jcoSyncCallFailure !== null) throw _jcoSyncCallFailure.error;
		if (STORE_TRAP.stopped) throw STORE_TRAP.error;
		try {
			postReturn3(ret);
		} catch (err) {
			err = _postReturnTrap(_jcoComponentPostReturnTrapContext, 0, err);
			throw err;
		}
		if (typeof retCopy === "object" && retCopy.tag === "err") throw new ComponentError(retCopy.val);
		return retCopy.val;
	} finally {
		_jcoSyncCallFailure = callerFailure;
	}
}
let numericsMulInteger;
function mulInteger(arg0, arg1) {
	const callerFailure = _jcoSyncCallFailure;
	_jcoSyncCallFailure = null;
	try {
		getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).throwIfTrapped();
		var { r0: v0_0, r1: v0_1, r2: v0_2, r3: v0_3, sign: v0_4 } = arg0;
		var val1 = v0_4;
		let enum1;
		switch (val1) {
			case "plus":
				enum1 = 0;
				break;
			case "minus":
				enum1 = 1;
				break;
			default:
				if (v0_4 instanceof Error) console.error(v0_4);
				throw new TypeError(`"${val1}" is not one of the cases of sign`);
		}
		var { r0: v2_0, r1: v2_1, r2: v2_2, r3: v2_3, sign: v2_4 } = arg1;
		var val3 = v2_4;
		let enum3;
		switch (val3) {
			case "plus":
				enum3 = 0;
				break;
			case "minus":
				enum3 = 1;
				break;
			default:
				if (v2_4 instanceof Error) console.error(v2_4);
				throw new TypeError(`"${val3}" is not one of the cases of sign`);
		}
		let ret;
		try {
			ret = numericsMulInteger(toUint64(_jcoStrictNumericContext, v0_0), toUint64(_jcoStrictNumericContext, v0_1), toUint64(_jcoStrictNumericContext, v0_2), toUint64(_jcoStrictNumericContext, v0_3), enum1, toUint64(_jcoStrictNumericContext, v2_0), toUint64(_jcoStrictNumericContext, v2_1), toUint64(_jcoStrictNumericContext, v2_2), toUint64(_jcoStrictNumericContext, v2_3), enum3);
		} catch (err) {
			if (typeof WebAssembly.Exception === "function" && err instanceof WebAssembly.Exception) err = new WebAssemblyRuntimeError("wasm trap: uncaught exception propagated out of component", { cause: err });
			getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).markTrapped(err);
			throw err;
		}
		let variant11;
		switch (dataView(_jcoDataViewCacheContext, memory0).getUint8(ret >>> 0, true)) {
			case 0: {
				let enum4;
				switch (dataView(_jcoDataViewCacheContext, memory0).getUint8((ret >>> 0) + 40, true)) {
					case 0:
						enum4 = "plus";
						break;
					case 1:
						enum4 = "minus";
						break;
					default: throw new TypeError("invalid discriminant specified for Sign");
				}
				variant11 = {
					tag: "ok",
					val: {
						r0: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 8, true))),
						r1: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 16, true))),
						r2: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 24, true))),
						r3: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 32, true))),
						sign: enum4
					}
				};
				break;
			}
			case 1: {
				let variant10;
				switch (dataView(_jcoDataViewCacheContext, memory0).getUint8((ret >>> 0) + 8, true)) {
					case 0:
						var ptr5 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len5 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer5 = memory0.buffer;
						if (ptr5 + len5 * 1 > buffer5.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant10 = {
							tag: "message",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer5, ptr5, len5))
						};
						break;
					case 1:
						var ptr6 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len6 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer6 = memory0.buffer;
						if (ptr6 + len6 * 1 > buffer6.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant10 = {
							tag: "overflow",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer6, ptr6, len6))
						};
						break;
					case 2:
						var ptr7 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len7 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer7 = memory0.buffer;
						if (ptr7 + len7 * 1 > buffer7.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant10 = {
							tag: "div-by-zero",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer7, ptr7, len7))
						};
						break;
					case 3:
						var ptr8 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len8 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer8 = memory0.buffer;
						if (ptr8 + len8 * 1 > buffer8.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant10 = {
							tag: "syntax",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer8, ptr8, len8))
						};
						break;
					case 4:
						var ptr9 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len9 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer9 = memory0.buffer;
						if (ptr9 + len9 * 1 > buffer9.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant10 = {
							tag: "validation",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer9, ptr9, len9))
						};
						break;
					default: throw new TypeError("invalid variant discriminant for NumericsError");
				}
				variant11 = {
					tag: "err",
					val: variant10
				};
				break;
			}
			default: throw new TypeError("invalid variant discriminant for expected");
		}
		const retCopy = variant11;
		if (_jcoSyncCallFailure !== null) throw _jcoSyncCallFailure.error;
		if (STORE_TRAP.stopped) throw STORE_TRAP.error;
		try {
			postReturn3(ret);
		} catch (err) {
			err = _postReturnTrap(_jcoComponentPostReturnTrapContext, 0, err);
			throw err;
		}
		if (typeof retCopy === "object" && retCopy.tag === "err") throw new ComponentError(retCopy.val);
		return retCopy.val;
	} finally {
		_jcoSyncCallFailure = callerFailure;
	}
}
let numericsDivInteger;
function divInteger(arg0, arg1) {
	const callerFailure = _jcoSyncCallFailure;
	_jcoSyncCallFailure = null;
	try {
		getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).throwIfTrapped();
		var { r0: v0_0, r1: v0_1, r2: v0_2, r3: v0_3, sign: v0_4 } = arg0;
		var val1 = v0_4;
		let enum1;
		switch (val1) {
			case "plus":
				enum1 = 0;
				break;
			case "minus":
				enum1 = 1;
				break;
			default:
				if (v0_4 instanceof Error) console.error(v0_4);
				throw new TypeError(`"${val1}" is not one of the cases of sign`);
		}
		var { r0: v2_0, r1: v2_1, r2: v2_2, r3: v2_3, sign: v2_4 } = arg1;
		var val3 = v2_4;
		let enum3;
		switch (val3) {
			case "plus":
				enum3 = 0;
				break;
			case "minus":
				enum3 = 1;
				break;
			default:
				if (v2_4 instanceof Error) console.error(v2_4);
				throw new TypeError(`"${val3}" is not one of the cases of sign`);
		}
		let ret;
		try {
			ret = numericsDivInteger(toUint64(_jcoStrictNumericContext, v0_0), toUint64(_jcoStrictNumericContext, v0_1), toUint64(_jcoStrictNumericContext, v0_2), toUint64(_jcoStrictNumericContext, v0_3), enum1, toUint64(_jcoStrictNumericContext, v2_0), toUint64(_jcoStrictNumericContext, v2_1), toUint64(_jcoStrictNumericContext, v2_2), toUint64(_jcoStrictNumericContext, v2_3), enum3);
		} catch (err) {
			if (typeof WebAssembly.Exception === "function" && err instanceof WebAssembly.Exception) err = new WebAssemblyRuntimeError("wasm trap: uncaught exception propagated out of component", { cause: err });
			getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).markTrapped(err);
			throw err;
		}
		let variant11;
		switch (dataView(_jcoDataViewCacheContext, memory0).getUint8(ret >>> 0, true)) {
			case 0: {
				let enum4;
				switch (dataView(_jcoDataViewCacheContext, memory0).getUint8((ret >>> 0) + 40, true)) {
					case 0:
						enum4 = "plus";
						break;
					case 1:
						enum4 = "minus";
						break;
					default: throw new TypeError("invalid discriminant specified for Sign");
				}
				variant11 = {
					tag: "ok",
					val: {
						r0: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 8, true))),
						r1: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 16, true))),
						r2: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 24, true))),
						r3: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 32, true))),
						sign: enum4
					}
				};
				break;
			}
			case 1: {
				let variant10;
				switch (dataView(_jcoDataViewCacheContext, memory0).getUint8((ret >>> 0) + 8, true)) {
					case 0:
						var ptr5 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len5 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer5 = memory0.buffer;
						if (ptr5 + len5 * 1 > buffer5.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant10 = {
							tag: "message",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer5, ptr5, len5))
						};
						break;
					case 1:
						var ptr6 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len6 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer6 = memory0.buffer;
						if (ptr6 + len6 * 1 > buffer6.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant10 = {
							tag: "overflow",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer6, ptr6, len6))
						};
						break;
					case 2:
						var ptr7 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len7 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer7 = memory0.buffer;
						if (ptr7 + len7 * 1 > buffer7.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant10 = {
							tag: "div-by-zero",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer7, ptr7, len7))
						};
						break;
					case 3:
						var ptr8 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len8 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer8 = memory0.buffer;
						if (ptr8 + len8 * 1 > buffer8.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant10 = {
							tag: "syntax",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer8, ptr8, len8))
						};
						break;
					case 4:
						var ptr9 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len9 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer9 = memory0.buffer;
						if (ptr9 + len9 * 1 > buffer9.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant10 = {
							tag: "validation",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer9, ptr9, len9))
						};
						break;
					default: throw new TypeError("invalid variant discriminant for NumericsError");
				}
				variant11 = {
					tag: "err",
					val: variant10
				};
				break;
			}
			default: throw new TypeError("invalid variant discriminant for expected");
		}
		const retCopy = variant11;
		if (_jcoSyncCallFailure !== null) throw _jcoSyncCallFailure.error;
		if (STORE_TRAP.stopped) throw STORE_TRAP.error;
		try {
			postReturn3(ret);
		} catch (err) {
			err = _postReturnTrap(_jcoComponentPostReturnTrapContext, 0, err);
			throw err;
		}
		if (typeof retCopy === "object" && retCopy.tag === "err") throw new ComponentError(retCopy.val);
		return retCopy.val;
	} finally {
		_jcoSyncCallFailure = callerFailure;
	}
}
let numericsMulAddDivRemInteger;
function mulAddDivRemInteger(arg0, arg1, arg2, arg3) {
	const callerFailure = _jcoSyncCallFailure;
	_jcoSyncCallFailure = null;
	try {
		getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).throwIfTrapped();
		var ptr0 = realloc0(0, 0, 8, 160);
		var { r0: v1_0, r1: v1_1, r2: v1_2, r3: v1_3, sign: v1_4 } = arg0;
		dataView(_jcoDataViewCacheContext, memory0).setBigInt64(ptr0 + 0, toUint64(_jcoStrictNumericContext, v1_0), true);
		dataView(_jcoDataViewCacheContext, memory0).setBigInt64(ptr0 + 8, toUint64(_jcoStrictNumericContext, v1_1), true);
		dataView(_jcoDataViewCacheContext, memory0).setBigInt64(ptr0 + 16, toUint64(_jcoStrictNumericContext, v1_2), true);
		dataView(_jcoDataViewCacheContext, memory0).setBigInt64(ptr0 + 24, toUint64(_jcoStrictNumericContext, v1_3), true);
		var val2 = v1_4;
		let enum2;
		switch (val2) {
			case "plus":
				enum2 = 0;
				break;
			case "minus":
				enum2 = 1;
				break;
			default:
				if (v1_4 instanceof Error) console.error(v1_4);
				throw new TypeError(`"${val2}" is not one of the cases of sign`);
		}
		dataView(_jcoDataViewCacheContext, memory0).setInt8(ptr0 + 32, enum2, true);
		var { r0: v3_0, r1: v3_1, r2: v3_2, r3: v3_3, sign: v3_4 } = arg1;
		dataView(_jcoDataViewCacheContext, memory0).setBigInt64(ptr0 + 40, toUint64(_jcoStrictNumericContext, v3_0), true);
		dataView(_jcoDataViewCacheContext, memory0).setBigInt64(ptr0 + 48, toUint64(_jcoStrictNumericContext, v3_1), true);
		dataView(_jcoDataViewCacheContext, memory0).setBigInt64(ptr0 + 56, toUint64(_jcoStrictNumericContext, v3_2), true);
		dataView(_jcoDataViewCacheContext, memory0).setBigInt64(ptr0 + 64, toUint64(_jcoStrictNumericContext, v3_3), true);
		var val4 = v3_4;
		let enum4;
		switch (val4) {
			case "plus":
				enum4 = 0;
				break;
			case "minus":
				enum4 = 1;
				break;
			default:
				if (v3_4 instanceof Error) console.error(v3_4);
				throw new TypeError(`"${val4}" is not one of the cases of sign`);
		}
		dataView(_jcoDataViewCacheContext, memory0).setInt8(ptr0 + 72, enum4, true);
		var { r0: v5_0, r1: v5_1, r2: v5_2, r3: v5_3, sign: v5_4 } = arg2;
		dataView(_jcoDataViewCacheContext, memory0).setBigInt64(ptr0 + 80, toUint64(_jcoStrictNumericContext, v5_0), true);
		dataView(_jcoDataViewCacheContext, memory0).setBigInt64(ptr0 + 88, toUint64(_jcoStrictNumericContext, v5_1), true);
		dataView(_jcoDataViewCacheContext, memory0).setBigInt64(ptr0 + 96, toUint64(_jcoStrictNumericContext, v5_2), true);
		dataView(_jcoDataViewCacheContext, memory0).setBigInt64(ptr0 + 104, toUint64(_jcoStrictNumericContext, v5_3), true);
		var val6 = v5_4;
		let enum6;
		switch (val6) {
			case "plus":
				enum6 = 0;
				break;
			case "minus":
				enum6 = 1;
				break;
			default:
				if (v5_4 instanceof Error) console.error(v5_4);
				throw new TypeError(`"${val6}" is not one of the cases of sign`);
		}
		dataView(_jcoDataViewCacheContext, memory0).setInt8(ptr0 + 112, enum6, true);
		var { r0: v7_0, r1: v7_1, r2: v7_2, r3: v7_3, sign: v7_4 } = arg3;
		dataView(_jcoDataViewCacheContext, memory0).setBigInt64(ptr0 + 120, toUint64(_jcoStrictNumericContext, v7_0), true);
		dataView(_jcoDataViewCacheContext, memory0).setBigInt64(ptr0 + 128, toUint64(_jcoStrictNumericContext, v7_1), true);
		dataView(_jcoDataViewCacheContext, memory0).setBigInt64(ptr0 + 136, toUint64(_jcoStrictNumericContext, v7_2), true);
		dataView(_jcoDataViewCacheContext, memory0).setBigInt64(ptr0 + 144, toUint64(_jcoStrictNumericContext, v7_3), true);
		var val8 = v7_4;
		let enum8;
		switch (val8) {
			case "plus":
				enum8 = 0;
				break;
			case "minus":
				enum8 = 1;
				break;
			default:
				if (v7_4 instanceof Error) console.error(v7_4);
				throw new TypeError(`"${val8}" is not one of the cases of sign`);
		}
		dataView(_jcoDataViewCacheContext, memory0).setInt8(ptr0 + 152, enum8, true);
		let ret;
		try {
			ret = numericsMulAddDivRemInteger(ptr0);
		} catch (err) {
			if (typeof WebAssembly.Exception === "function" && err instanceof WebAssembly.Exception) err = new WebAssemblyRuntimeError("wasm trap: uncaught exception propagated out of component", { cause: err });
			getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).markTrapped(err);
			throw err;
		}
		let variant17;
		switch (dataView(_jcoDataViewCacheContext, memory0).getUint8(ret >>> 0, true)) {
			case 0: {
				let enum9;
				switch (dataView(_jcoDataViewCacheContext, memory0).getUint8((ret >>> 0) + 40, true)) {
					case 0:
						enum9 = "plus";
						break;
					case 1:
						enum9 = "minus";
						break;
					default: throw new TypeError("invalid discriminant specified for Sign");
				}
				let enum10;
				switch (dataView(_jcoDataViewCacheContext, memory0).getUint8((ret >>> 0) + 80, true)) {
					case 0:
						enum10 = "plus";
						break;
					case 1:
						enum10 = "minus";
						break;
					default: throw new TypeError("invalid discriminant specified for Sign");
				}
				variant17 = {
					tag: "ok",
					val: [{
						r0: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 8, true))),
						r1: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 16, true))),
						r2: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 24, true))),
						r3: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 32, true))),
						sign: enum9
					}, {
						r0: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 48, true))),
						r1: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 56, true))),
						r2: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 64, true))),
						r3: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 72, true))),
						sign: enum10
					}]
				};
				break;
			}
			case 1: {
				let variant16;
				switch (dataView(_jcoDataViewCacheContext, memory0).getUint8((ret >>> 0) + 8, true)) {
					case 0:
						var ptr11 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len11 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer11 = memory0.buffer;
						if (ptr11 + len11 * 1 > buffer11.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant16 = {
							tag: "message",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer11, ptr11, len11))
						};
						break;
					case 1:
						var ptr12 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len12 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer12 = memory0.buffer;
						if (ptr12 + len12 * 1 > buffer12.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant16 = {
							tag: "overflow",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer12, ptr12, len12))
						};
						break;
					case 2:
						var ptr13 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len13 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer13 = memory0.buffer;
						if (ptr13 + len13 * 1 > buffer13.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant16 = {
							tag: "div-by-zero",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer13, ptr13, len13))
						};
						break;
					case 3:
						var ptr14 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len14 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer14 = memory0.buffer;
						if (ptr14 + len14 * 1 > buffer14.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant16 = {
							tag: "syntax",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer14, ptr14, len14))
						};
						break;
					case 4:
						var ptr15 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len15 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer15 = memory0.buffer;
						if (ptr15 + len15 * 1 > buffer15.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant16 = {
							tag: "validation",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer15, ptr15, len15))
						};
						break;
					default: throw new TypeError("invalid variant discriminant for NumericsError");
				}
				variant17 = {
					tag: "err",
					val: variant16
				};
				break;
			}
			default: throw new TypeError("invalid variant discriminant for expected");
		}
		const retCopy = variant17;
		if (_jcoSyncCallFailure !== null) throw _jcoSyncCallFailure.error;
		if (STORE_TRAP.stopped) throw STORE_TRAP.error;
		try {
			postReturn3(ret);
		} catch (err) {
			err = _postReturnTrap(_jcoComponentPostReturnTrapContext, 0, err);
			throw err;
		}
		if (typeof retCopy === "object" && retCopy.tag === "err") throw new ComponentError(retCopy.val);
		return retCopy.val;
	} finally {
		_jcoSyncCallFailure = callerFailure;
	}
}
let numericsSqrtInteger;
function sqrtInteger(arg0) {
	const callerFailure = _jcoSyncCallFailure;
	_jcoSyncCallFailure = null;
	try {
		getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).throwIfTrapped();
		var { r0: v0_0, r1: v0_1, r2: v0_2, r3: v0_3, sign: v0_4 } = arg0;
		var val1 = v0_4;
		let enum1;
		switch (val1) {
			case "plus":
				enum1 = 0;
				break;
			case "minus":
				enum1 = 1;
				break;
			default:
				if (v0_4 instanceof Error) console.error(v0_4);
				throw new TypeError(`"${val1}" is not one of the cases of sign`);
		}
		let ret;
		try {
			ret = numericsSqrtInteger(toUint64(_jcoStrictNumericContext, v0_0), toUint64(_jcoStrictNumericContext, v0_1), toUint64(_jcoStrictNumericContext, v0_2), toUint64(_jcoStrictNumericContext, v0_3), enum1);
		} catch (err) {
			if (typeof WebAssembly.Exception === "function" && err instanceof WebAssembly.Exception) err = new WebAssemblyRuntimeError("wasm trap: uncaught exception propagated out of component", { cause: err });
			getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).markTrapped(err);
			throw err;
		}
		let variant9;
		switch (dataView(_jcoDataViewCacheContext, memory0).getUint8(ret >>> 0, true)) {
			case 0: {
				let enum2;
				switch (dataView(_jcoDataViewCacheContext, memory0).getUint8((ret >>> 0) + 40, true)) {
					case 0:
						enum2 = "plus";
						break;
					case 1:
						enum2 = "minus";
						break;
					default: throw new TypeError("invalid discriminant specified for Sign");
				}
				variant9 = {
					tag: "ok",
					val: {
						r0: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 8, true))),
						r1: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 16, true))),
						r2: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 24, true))),
						r3: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 32, true))),
						sign: enum2
					}
				};
				break;
			}
			case 1: {
				let variant8;
				switch (dataView(_jcoDataViewCacheContext, memory0).getUint8((ret >>> 0) + 8, true)) {
					case 0:
						var ptr3 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len3 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer3 = memory0.buffer;
						if (ptr3 + len3 * 1 > buffer3.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant8 = {
							tag: "message",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer3, ptr3, len3))
						};
						break;
					case 1:
						var ptr4 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len4 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer4 = memory0.buffer;
						if (ptr4 + len4 * 1 > buffer4.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant8 = {
							tag: "overflow",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer4, ptr4, len4))
						};
						break;
					case 2:
						var ptr5 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len5 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer5 = memory0.buffer;
						if (ptr5 + len5 * 1 > buffer5.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant8 = {
							tag: "div-by-zero",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer5, ptr5, len5))
						};
						break;
					case 3:
						var ptr6 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len6 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer6 = memory0.buffer;
						if (ptr6 + len6 * 1 > buffer6.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant8 = {
							tag: "syntax",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer6, ptr6, len6))
						};
						break;
					case 4:
						var ptr7 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len7 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer7 = memory0.buffer;
						if (ptr7 + len7 * 1 > buffer7.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant8 = {
							tag: "validation",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer7, ptr7, len7))
						};
						break;
					default: throw new TypeError("invalid variant discriminant for NumericsError");
				}
				variant9 = {
					tag: "err",
					val: variant8
				};
				break;
			}
			default: throw new TypeError("invalid variant discriminant for expected");
		}
		const retCopy = variant9;
		if (_jcoSyncCallFailure !== null) throw _jcoSyncCallFailure.error;
		if (STORE_TRAP.stopped) throw STORE_TRAP.error;
		try {
			postReturn3(ret);
		} catch (err) {
			err = _postReturnTrap(_jcoComponentPostReturnTrapContext, 0, err);
			throw err;
		}
		if (typeof retCopy === "object" && retCopy.tag === "err") throw new ComponentError(retCopy.val);
		return retCopy.val;
	} finally {
		_jcoSyncCallFailure = callerFailure;
	}
}
let numericsIntegerToDecimal;
function integerToDecimal(arg0) {
	const callerFailure = _jcoSyncCallFailure;
	_jcoSyncCallFailure = null;
	try {
		getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).throwIfTrapped();
		var { r0: v0_0, r1: v0_1, r2: v0_2, r3: v0_3, sign: v0_4 } = arg0;
		var val1 = v0_4;
		let enum1;
		switch (val1) {
			case "plus":
				enum1 = 0;
				break;
			case "minus":
				enum1 = 1;
				break;
			default:
				if (v0_4 instanceof Error) console.error(v0_4);
				throw new TypeError(`"${val1}" is not one of the cases of sign`);
		}
		let ret;
		try {
			ret = numericsIntegerToDecimal(toUint64(_jcoStrictNumericContext, v0_0), toUint64(_jcoStrictNumericContext, v0_1), toUint64(_jcoStrictNumericContext, v0_2), toUint64(_jcoStrictNumericContext, v0_3), enum1);
		} catch (err) {
			if (typeof WebAssembly.Exception === "function" && err instanceof WebAssembly.Exception) err = new WebAssemblyRuntimeError("wasm trap: uncaught exception propagated out of component", { cause: err });
			getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).markTrapped(err);
			throw err;
		}
		let variant9;
		switch (dataView(_jcoDataViewCacheContext, memory0).getUint8(ret >>> 0, true)) {
			case 0: {
				let enum2;
				switch (dataView(_jcoDataViewCacheContext, memory0).getUint8((ret >>> 0) + 40, true)) {
					case 0:
						enum2 = "plus";
						break;
					case 1:
						enum2 = "minus";
						break;
					default: throw new TypeError("invalid discriminant specified for Sign");
				}
				variant9 = {
					tag: "ok",
					val: {
						r0: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 8, true))),
						r1: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 16, true))),
						r2: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 24, true))),
						r3: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 32, true))),
						sign: enum2
					}
				};
				break;
			}
			case 1: {
				let variant8;
				switch (dataView(_jcoDataViewCacheContext, memory0).getUint8((ret >>> 0) + 8, true)) {
					case 0:
						var ptr3 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len3 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer3 = memory0.buffer;
						if (ptr3 + len3 * 1 > buffer3.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant8 = {
							tag: "message",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer3, ptr3, len3))
						};
						break;
					case 1:
						var ptr4 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len4 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer4 = memory0.buffer;
						if (ptr4 + len4 * 1 > buffer4.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant8 = {
							tag: "overflow",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer4, ptr4, len4))
						};
						break;
					case 2:
						var ptr5 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len5 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer5 = memory0.buffer;
						if (ptr5 + len5 * 1 > buffer5.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant8 = {
							tag: "div-by-zero",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer5, ptr5, len5))
						};
						break;
					case 3:
						var ptr6 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len6 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer6 = memory0.buffer;
						if (ptr6 + len6 * 1 > buffer6.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant8 = {
							tag: "syntax",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer6, ptr6, len6))
						};
						break;
					case 4:
						var ptr7 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len7 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer7 = memory0.buffer;
						if (ptr7 + len7 * 1 > buffer7.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant8 = {
							tag: "validation",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer7, ptr7, len7))
						};
						break;
					default: throw new TypeError("invalid variant discriminant for NumericsError");
				}
				variant9 = {
					tag: "err",
					val: variant8
				};
				break;
			}
			default: throw new TypeError("invalid variant discriminant for expected");
		}
		const retCopy = variant9;
		if (_jcoSyncCallFailure !== null) throw _jcoSyncCallFailure.error;
		if (STORE_TRAP.stopped) throw STORE_TRAP.error;
		try {
			postReturn3(ret);
		} catch (err) {
			err = _postReturnTrap(_jcoComponentPostReturnTrapContext, 0, err);
			throw err;
		}
		if (typeof retCopy === "object" && retCopy.tag === "err") throw new ComponentError(retCopy.val);
		return retCopy.val;
	} finally {
		_jcoSyncCallFailure = callerFailure;
	}
}
let numericsDecimalToInteger;
function decimalToInteger(arg0) {
	const callerFailure = _jcoSyncCallFailure;
	_jcoSyncCallFailure = null;
	try {
		getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).throwIfTrapped();
		var { r0: v0_0, r1: v0_1, r2: v0_2, r3: v0_3, sign: v0_4 } = arg0;
		var val1 = v0_4;
		let enum1;
		switch (val1) {
			case "plus":
				enum1 = 0;
				break;
			case "minus":
				enum1 = 1;
				break;
			default:
				if (v0_4 instanceof Error) console.error(v0_4);
				throw new TypeError(`"${val1}" is not one of the cases of sign`);
		}
		let ret;
		try {
			ret = numericsDecimalToInteger(toUint64(_jcoStrictNumericContext, v0_0), toUint64(_jcoStrictNumericContext, v0_1), toUint64(_jcoStrictNumericContext, v0_2), toUint64(_jcoStrictNumericContext, v0_3), enum1);
		} catch (err) {
			if (typeof WebAssembly.Exception === "function" && err instanceof WebAssembly.Exception) err = new WebAssemblyRuntimeError("wasm trap: uncaught exception propagated out of component", { cause: err });
			getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).markTrapped(err);
			throw err;
		}
		let variant9;
		switch (dataView(_jcoDataViewCacheContext, memory0).getUint8(ret >>> 0, true)) {
			case 0: {
				let enum2;
				switch (dataView(_jcoDataViewCacheContext, memory0).getUint8((ret >>> 0) + 40, true)) {
					case 0:
						enum2 = "plus";
						break;
					case 1:
						enum2 = "minus";
						break;
					default: throw new TypeError("invalid discriminant specified for Sign");
				}
				variant9 = {
					tag: "ok",
					val: {
						r0: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 8, true))),
						r1: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 16, true))),
						r2: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 24, true))),
						r3: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 32, true))),
						sign: enum2
					}
				};
				break;
			}
			case 1: {
				let variant8;
				switch (dataView(_jcoDataViewCacheContext, memory0).getUint8((ret >>> 0) + 8, true)) {
					case 0:
						var ptr3 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len3 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer3 = memory0.buffer;
						if (ptr3 + len3 * 1 > buffer3.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant8 = {
							tag: "message",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer3, ptr3, len3))
						};
						break;
					case 1:
						var ptr4 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len4 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer4 = memory0.buffer;
						if (ptr4 + len4 * 1 > buffer4.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant8 = {
							tag: "overflow",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer4, ptr4, len4))
						};
						break;
					case 2:
						var ptr5 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len5 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer5 = memory0.buffer;
						if (ptr5 + len5 * 1 > buffer5.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant8 = {
							tag: "div-by-zero",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer5, ptr5, len5))
						};
						break;
					case 3:
						var ptr6 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len6 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer6 = memory0.buffer;
						if (ptr6 + len6 * 1 > buffer6.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant8 = {
							tag: "syntax",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer6, ptr6, len6))
						};
						break;
					case 4:
						var ptr7 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len7 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer7 = memory0.buffer;
						if (ptr7 + len7 * 1 > buffer7.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant8 = {
							tag: "validation",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer7, ptr7, len7))
						};
						break;
					default: throw new TypeError("invalid variant discriminant for NumericsError");
				}
				variant9 = {
					tag: "err",
					val: variant8
				};
				break;
			}
			default: throw new TypeError("invalid variant discriminant for expected");
		}
		const retCopy = variant9;
		if (_jcoSyncCallFailure !== null) throw _jcoSyncCallFailure.error;
		if (STORE_TRAP.stopped) throw STORE_TRAP.error;
		try {
			postReturn3(ret);
		} catch (err) {
			err = _postReturnTrap(_jcoComponentPostReturnTrapContext, 0, err);
			throw err;
		}
		if (typeof retCopy === "object" && retCopy.tag === "err") throw new ComponentError(retCopy.val);
		return retCopy.val;
	} finally {
		_jcoSyncCallFailure = callerFailure;
	}
}
let numericsU64ToDecimal;
function u64ToDecimal(arg0) {
	const callerFailure = _jcoSyncCallFailure;
	_jcoSyncCallFailure = null;
	try {
		getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).throwIfTrapped();
		let ret;
		try {
			ret = numericsU64ToDecimal(toUint64(_jcoStrictNumericContext, arg0));
		} catch (err) {
			if (typeof WebAssembly.Exception === "function" && err instanceof WebAssembly.Exception) err = new WebAssemblyRuntimeError("wasm trap: uncaught exception propagated out of component", { cause: err });
			getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).markTrapped(err);
			throw err;
		}
		let variant7;
		switch (dataView(_jcoDataViewCacheContext, memory0).getUint8(ret >>> 0, true)) {
			case 0: {
				let enum0;
				switch (dataView(_jcoDataViewCacheContext, memory0).getUint8((ret >>> 0) + 40, true)) {
					case 0:
						enum0 = "plus";
						break;
					case 1:
						enum0 = "minus";
						break;
					default: throw new TypeError("invalid discriminant specified for Sign");
				}
				variant7 = {
					tag: "ok",
					val: {
						r0: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 8, true))),
						r1: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 16, true))),
						r2: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 24, true))),
						r3: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 32, true))),
						sign: enum0
					}
				};
				break;
			}
			case 1: {
				let variant6;
				switch (dataView(_jcoDataViewCacheContext, memory0).getUint8((ret >>> 0) + 8, true)) {
					case 0:
						var ptr1 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len1 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer1 = memory0.buffer;
						if (ptr1 + len1 * 1 > buffer1.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant6 = {
							tag: "message",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer1, ptr1, len1))
						};
						break;
					case 1:
						var ptr2 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len2 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer2 = memory0.buffer;
						if (ptr2 + len2 * 1 > buffer2.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant6 = {
							tag: "overflow",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer2, ptr2, len2))
						};
						break;
					case 2:
						var ptr3 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len3 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer3 = memory0.buffer;
						if (ptr3 + len3 * 1 > buffer3.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant6 = {
							tag: "div-by-zero",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer3, ptr3, len3))
						};
						break;
					case 3:
						var ptr4 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len4 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer4 = memory0.buffer;
						if (ptr4 + len4 * 1 > buffer4.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant6 = {
							tag: "syntax",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer4, ptr4, len4))
						};
						break;
					case 4:
						var ptr5 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len5 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer5 = memory0.buffer;
						if (ptr5 + len5 * 1 > buffer5.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant6 = {
							tag: "validation",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer5, ptr5, len5))
						};
						break;
					default: throw new TypeError("invalid variant discriminant for NumericsError");
				}
				variant7 = {
					tag: "err",
					val: variant6
				};
				break;
			}
			default: throw new TypeError("invalid variant discriminant for expected");
		}
		const retCopy = variant7;
		if (_jcoSyncCallFailure !== null) throw _jcoSyncCallFailure.error;
		if (STORE_TRAP.stopped) throw STORE_TRAP.error;
		try {
			postReturn3(ret);
		} catch (err) {
			err = _postReturnTrap(_jcoComponentPostReturnTrapContext, 0, err);
			throw err;
		}
		if (typeof retCopy === "object" && retCopy.tag === "err") throw new ComponentError(retCopy.val);
		return retCopy.val;
	} finally {
		_jcoSyncCallFailure = callerFailure;
	}
}
let numericsS64ToDecimal;
function s64ToDecimal(arg0) {
	const callerFailure = _jcoSyncCallFailure;
	_jcoSyncCallFailure = null;
	try {
		getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).throwIfTrapped();
		let ret;
		try {
			ret = numericsS64ToDecimal(toInt64(_jcoStrictNumericContext, arg0));
		} catch (err) {
			if (typeof WebAssembly.Exception === "function" && err instanceof WebAssembly.Exception) err = new WebAssemblyRuntimeError("wasm trap: uncaught exception propagated out of component", { cause: err });
			getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).markTrapped(err);
			throw err;
		}
		let variant7;
		switch (dataView(_jcoDataViewCacheContext, memory0).getUint8(ret >>> 0, true)) {
			case 0: {
				let enum0;
				switch (dataView(_jcoDataViewCacheContext, memory0).getUint8((ret >>> 0) + 40, true)) {
					case 0:
						enum0 = "plus";
						break;
					case 1:
						enum0 = "minus";
						break;
					default: throw new TypeError("invalid discriminant specified for Sign");
				}
				variant7 = {
					tag: "ok",
					val: {
						r0: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 8, true))),
						r1: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 16, true))),
						r2: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 24, true))),
						r3: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 32, true))),
						sign: enum0
					}
				};
				break;
			}
			case 1: {
				let variant6;
				switch (dataView(_jcoDataViewCacheContext, memory0).getUint8((ret >>> 0) + 8, true)) {
					case 0:
						var ptr1 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len1 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer1 = memory0.buffer;
						if (ptr1 + len1 * 1 > buffer1.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant6 = {
							tag: "message",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer1, ptr1, len1))
						};
						break;
					case 1:
						var ptr2 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len2 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer2 = memory0.buffer;
						if (ptr2 + len2 * 1 > buffer2.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant6 = {
							tag: "overflow",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer2, ptr2, len2))
						};
						break;
					case 2:
						var ptr3 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len3 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer3 = memory0.buffer;
						if (ptr3 + len3 * 1 > buffer3.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant6 = {
							tag: "div-by-zero",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer3, ptr3, len3))
						};
						break;
					case 3:
						var ptr4 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len4 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer4 = memory0.buffer;
						if (ptr4 + len4 * 1 > buffer4.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant6 = {
							tag: "syntax",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer4, ptr4, len4))
						};
						break;
					case 4:
						var ptr5 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len5 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer5 = memory0.buffer;
						if (ptr5 + len5 * 1 > buffer5.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant6 = {
							tag: "validation",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer5, ptr5, len5))
						};
						break;
					default: throw new TypeError("invalid variant discriminant for NumericsError");
				}
				variant7 = {
					tag: "err",
					val: variant6
				};
				break;
			}
			default: throw new TypeError("invalid variant discriminant for expected");
		}
		const retCopy = variant7;
		if (_jcoSyncCallFailure !== null) throw _jcoSyncCallFailure.error;
		if (STORE_TRAP.stopped) throw STORE_TRAP.error;
		try {
			postReturn3(ret);
		} catch (err) {
			err = _postReturnTrap(_jcoComponentPostReturnTrapContext, 0, err);
			throw err;
		}
		if (typeof retCopy === "object" && retCopy.tag === "err") throw new ComponentError(retCopy.val);
		return retCopy.val;
	} finally {
		_jcoSyncCallFailure = callerFailure;
	}
}
let numericsF64ToDecimal;
function f64ToDecimal(arg0) {
	const callerFailure = _jcoSyncCallFailure;
	_jcoSyncCallFailure = null;
	try {
		getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).throwIfTrapped();
		let ret;
		try {
			ret = numericsF64ToDecimal(+arg0);
		} catch (err) {
			if (typeof WebAssembly.Exception === "function" && err instanceof WebAssembly.Exception) err = new WebAssemblyRuntimeError("wasm trap: uncaught exception propagated out of component", { cause: err });
			getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).markTrapped(err);
			throw err;
		}
		let variant7;
		switch (dataView(_jcoDataViewCacheContext, memory0).getUint8(ret >>> 0, true)) {
			case 0: {
				let enum0;
				switch (dataView(_jcoDataViewCacheContext, memory0).getUint8((ret >>> 0) + 40, true)) {
					case 0:
						enum0 = "plus";
						break;
					case 1:
						enum0 = "minus";
						break;
					default: throw new TypeError("invalid discriminant specified for Sign");
				}
				variant7 = {
					tag: "ok",
					val: {
						r0: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 8, true))),
						r1: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 16, true))),
						r2: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 24, true))),
						r3: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 32, true))),
						sign: enum0
					}
				};
				break;
			}
			case 1: {
				let variant6;
				switch (dataView(_jcoDataViewCacheContext, memory0).getUint8((ret >>> 0) + 8, true)) {
					case 0:
						var ptr1 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len1 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer1 = memory0.buffer;
						if (ptr1 + len1 * 1 > buffer1.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant6 = {
							tag: "message",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer1, ptr1, len1))
						};
						break;
					case 1:
						var ptr2 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len2 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer2 = memory0.buffer;
						if (ptr2 + len2 * 1 > buffer2.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant6 = {
							tag: "overflow",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer2, ptr2, len2))
						};
						break;
					case 2:
						var ptr3 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len3 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer3 = memory0.buffer;
						if (ptr3 + len3 * 1 > buffer3.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant6 = {
							tag: "div-by-zero",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer3, ptr3, len3))
						};
						break;
					case 3:
						var ptr4 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len4 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer4 = memory0.buffer;
						if (ptr4 + len4 * 1 > buffer4.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant6 = {
							tag: "syntax",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer4, ptr4, len4))
						};
						break;
					case 4:
						var ptr5 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len5 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer5 = memory0.buffer;
						if (ptr5 + len5 * 1 > buffer5.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant6 = {
							tag: "validation",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer5, ptr5, len5))
						};
						break;
					default: throw new TypeError("invalid variant discriminant for NumericsError");
				}
				variant7 = {
					tag: "err",
					val: variant6
				};
				break;
			}
			default: throw new TypeError("invalid variant discriminant for expected");
		}
		const retCopy = variant7;
		if (_jcoSyncCallFailure !== null) throw _jcoSyncCallFailure.error;
		if (STORE_TRAP.stopped) throw STORE_TRAP.error;
		try {
			postReturn3(ret);
		} catch (err) {
			err = _postReturnTrap(_jcoComponentPostReturnTrapContext, 0, err);
			throw err;
		}
		if (typeof retCopy === "object" && retCopy.tag === "err") throw new ComponentError(retCopy.val);
		return retCopy.val;
	} finally {
		_jcoSyncCallFailure = callerFailure;
	}
}
let numericsStringToDecimal;
function stringToDecimal(arg0) {
	const callerFailure = _jcoSyncCallFailure;
	_jcoSyncCallFailure = null;
	try {
		getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).throwIfTrapped();
		var encodeRes = _utf8AllocateAndEncode(TEXT_ENCODER_UTF8, arg0, realloc0, memory0);
		var ptr0 = encodeRes.ptr;
		var len0 = encodeRes.len;
		let ret;
		try {
			ret = numericsStringToDecimal(ptr0, len0);
		} catch (err) {
			if (typeof WebAssembly.Exception === "function" && err instanceof WebAssembly.Exception) err = new WebAssemblyRuntimeError("wasm trap: uncaught exception propagated out of component", { cause: err });
			getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).markTrapped(err);
			throw err;
		}
		let variant8;
		switch (dataView(_jcoDataViewCacheContext, memory0).getUint8(ret >>> 0, true)) {
			case 0: {
				let enum1;
				switch (dataView(_jcoDataViewCacheContext, memory0).getUint8((ret >>> 0) + 40, true)) {
					case 0:
						enum1 = "plus";
						break;
					case 1:
						enum1 = "minus";
						break;
					default: throw new TypeError("invalid discriminant specified for Sign");
				}
				variant8 = {
					tag: "ok",
					val: {
						r0: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 8, true))),
						r1: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 16, true))),
						r2: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 24, true))),
						r3: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 32, true))),
						sign: enum1
					}
				};
				break;
			}
			case 1: {
				let variant7;
				switch (dataView(_jcoDataViewCacheContext, memory0).getUint8((ret >>> 0) + 8, true)) {
					case 0:
						var ptr2 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len2 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer2 = memory0.buffer;
						if (ptr2 + len2 * 1 > buffer2.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant7 = {
							tag: "message",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer2, ptr2, len2))
						};
						break;
					case 1:
						var ptr3 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len3 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer3 = memory0.buffer;
						if (ptr3 + len3 * 1 > buffer3.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant7 = {
							tag: "overflow",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer3, ptr3, len3))
						};
						break;
					case 2:
						var ptr4 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len4 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer4 = memory0.buffer;
						if (ptr4 + len4 * 1 > buffer4.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant7 = {
							tag: "div-by-zero",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer4, ptr4, len4))
						};
						break;
					case 3:
						var ptr5 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len5 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer5 = memory0.buffer;
						if (ptr5 + len5 * 1 > buffer5.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant7 = {
							tag: "syntax",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer5, ptr5, len5))
						};
						break;
					case 4:
						var ptr6 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len6 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer6 = memory0.buffer;
						if (ptr6 + len6 * 1 > buffer6.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant7 = {
							tag: "validation",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer6, ptr6, len6))
						};
						break;
					default: throw new TypeError("invalid variant discriminant for NumericsError");
				}
				variant8 = {
					tag: "err",
					val: variant7
				};
				break;
			}
			default: throw new TypeError("invalid variant discriminant for expected");
		}
		const retCopy = variant8;
		if (_jcoSyncCallFailure !== null) throw _jcoSyncCallFailure.error;
		if (STORE_TRAP.stopped) throw STORE_TRAP.error;
		try {
			postReturn3(ret);
		} catch (err) {
			err = _postReturnTrap(_jcoComponentPostReturnTrapContext, 0, err);
			throw err;
		}
		if (typeof retCopy === "object" && retCopy.tag === "err") throw new ComponentError(retCopy.val);
		return retCopy.val;
	} finally {
		_jcoSyncCallFailure = callerFailure;
	}
}
let numericsDecimalToString;
function decimalToString(arg0) {
	const callerFailure = _jcoSyncCallFailure;
	_jcoSyncCallFailure = null;
	try {
		getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).throwIfTrapped();
		var { r0: v0_0, r1: v0_1, r2: v0_2, r3: v0_3, sign: v0_4 } = arg0;
		var val1 = v0_4;
		let enum1;
		switch (val1) {
			case "plus":
				enum1 = 0;
				break;
			case "minus":
				enum1 = 1;
				break;
			default:
				if (v0_4 instanceof Error) console.error(v0_4);
				throw new TypeError(`"${val1}" is not one of the cases of sign`);
		}
		let ret;
		try {
			ret = numericsDecimalToString(toUint64(_jcoStrictNumericContext, v0_0), toUint64(_jcoStrictNumericContext, v0_1), toUint64(_jcoStrictNumericContext, v0_2), toUint64(_jcoStrictNumericContext, v0_3), enum1);
		} catch (err) {
			if (typeof WebAssembly.Exception === "function" && err instanceof WebAssembly.Exception) err = new WebAssemblyRuntimeError("wasm trap: uncaught exception propagated out of component", { cause: err });
			getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).markTrapped(err);
			throw err;
		}
		var ptr2 = dataView(_jcoDataViewCacheContext, memory0).getUint32(ret >>> 0, true) >>> 0;
		var len2 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 4, true) >>> 0;
		var buffer2 = memory0.buffer;
		if (ptr2 + len2 * 1 > buffer2.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
		var result2 = _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer2, ptr2, len2));
		if (_jcoSyncCallFailure !== null) throw _jcoSyncCallFailure.error;
		if (STORE_TRAP.stopped) throw STORE_TRAP.error;
		const retCopy = result2;
		try {
			postReturn4(ret);
		} catch (err) {
			err = _postReturnTrap(_jcoComponentPostReturnTrapContext, 0, err);
			throw err;
		}
		return retCopy;
	} finally {
		_jcoSyncCallFailure = callerFailure;
	}
}
let numericsEqDecimal;
function eqDecimal(arg0, arg1) {
	const callerFailure = _jcoSyncCallFailure;
	_jcoSyncCallFailure = null;
	try {
		getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).throwIfTrapped();
		var { r0: v0_0, r1: v0_1, r2: v0_2, r3: v0_3, sign: v0_4 } = arg0;
		var val1 = v0_4;
		let enum1;
		switch (val1) {
			case "plus":
				enum1 = 0;
				break;
			case "minus":
				enum1 = 1;
				break;
			default:
				if (v0_4 instanceof Error) console.error(v0_4);
				throw new TypeError(`"${val1}" is not one of the cases of sign`);
		}
		var { r0: v2_0, r1: v2_1, r2: v2_2, r3: v2_3, sign: v2_4 } = arg1;
		var val3 = v2_4;
		let enum3;
		switch (val3) {
			case "plus":
				enum3 = 0;
				break;
			case "minus":
				enum3 = 1;
				break;
			default:
				if (v2_4 instanceof Error) console.error(v2_4);
				throw new TypeError(`"${val3}" is not one of the cases of sign`);
		}
		let ret;
		try {
			ret = numericsEqDecimal(toUint64(_jcoStrictNumericContext, v0_0), toUint64(_jcoStrictNumericContext, v0_1), toUint64(_jcoStrictNumericContext, v0_2), toUint64(_jcoStrictNumericContext, v0_3), enum1, toUint64(_jcoStrictNumericContext, v2_0), toUint64(_jcoStrictNumericContext, v2_1), toUint64(_jcoStrictNumericContext, v2_2), toUint64(_jcoStrictNumericContext, v2_3), enum3);
		} catch (err) {
			if (typeof WebAssembly.Exception === "function" && err instanceof WebAssembly.Exception) err = new WebAssemblyRuntimeError("wasm trap: uncaught exception propagated out of component", { cause: err });
			getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).markTrapped(err);
			throw err;
		}
		let variant10;
		switch (dataView(_jcoDataViewCacheContext, memory0).getUint8(ret >>> 0, true)) {
			case 0:
				variant10 = {
					tag: "ok",
					val: dataView(_jcoDataViewCacheContext, memory0).getUint8((ret >>> 0) + 4, true) !== 0
				};
				break;
			case 1: {
				let variant9;
				switch (dataView(_jcoDataViewCacheContext, memory0).getUint8((ret >>> 0) + 4, true)) {
					case 0:
						var ptr4 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 8, true) >>> 0;
						var len4 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var buffer4 = memory0.buffer;
						if (ptr4 + len4 * 1 > buffer4.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant9 = {
							tag: "message",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer4, ptr4, len4))
						};
						break;
					case 1:
						var ptr5 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 8, true) >>> 0;
						var len5 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var buffer5 = memory0.buffer;
						if (ptr5 + len5 * 1 > buffer5.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant9 = {
							tag: "overflow",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer5, ptr5, len5))
						};
						break;
					case 2:
						var ptr6 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 8, true) >>> 0;
						var len6 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var buffer6 = memory0.buffer;
						if (ptr6 + len6 * 1 > buffer6.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant9 = {
							tag: "div-by-zero",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer6, ptr6, len6))
						};
						break;
					case 3:
						var ptr7 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 8, true) >>> 0;
						var len7 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var buffer7 = memory0.buffer;
						if (ptr7 + len7 * 1 > buffer7.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant9 = {
							tag: "syntax",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer7, ptr7, len7))
						};
						break;
					case 4:
						var ptr8 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 8, true) >>> 0;
						var len8 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var buffer8 = memory0.buffer;
						if (ptr8 + len8 * 1 > buffer8.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant9 = {
							tag: "validation",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer8, ptr8, len8))
						};
						break;
					default: throw new TypeError("invalid variant discriminant for NumericsError");
				}
				variant10 = {
					tag: "err",
					val: variant9
				};
				break;
			}
			default: throw new TypeError("invalid variant discriminant for expected");
		}
		const retCopy = variant10;
		if (_jcoSyncCallFailure !== null) throw _jcoSyncCallFailure.error;
		if (STORE_TRAP.stopped) throw STORE_TRAP.error;
		try {
			postReturn5(ret);
		} catch (err) {
			err = _postReturnTrap(_jcoComponentPostReturnTrapContext, 0, err);
			throw err;
		}
		if (typeof retCopy === "object" && retCopy.tag === "err") throw new ComponentError(retCopy.val);
		return retCopy.val;
	} finally {
		_jcoSyncCallFailure = callerFailure;
	}
}
let numericsCmpDecimal;
function cmpDecimal(arg0, arg1) {
	const callerFailure = _jcoSyncCallFailure;
	_jcoSyncCallFailure = null;
	try {
		getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).throwIfTrapped();
		var { r0: v0_0, r1: v0_1, r2: v0_2, r3: v0_3, sign: v0_4 } = arg0;
		var val1 = v0_4;
		let enum1;
		switch (val1) {
			case "plus":
				enum1 = 0;
				break;
			case "minus":
				enum1 = 1;
				break;
			default:
				if (v0_4 instanceof Error) console.error(v0_4);
				throw new TypeError(`"${val1}" is not one of the cases of sign`);
		}
		var { r0: v2_0, r1: v2_1, r2: v2_2, r3: v2_3, sign: v2_4 } = arg1;
		var val3 = v2_4;
		let enum3;
		switch (val3) {
			case "plus":
				enum3 = 0;
				break;
			case "minus":
				enum3 = 1;
				break;
			default:
				if (v2_4 instanceof Error) console.error(v2_4);
				throw new TypeError(`"${val3}" is not one of the cases of sign`);
		}
		let ret;
		try {
			ret = numericsCmpDecimal(toUint64(_jcoStrictNumericContext, v0_0), toUint64(_jcoStrictNumericContext, v0_1), toUint64(_jcoStrictNumericContext, v0_2), toUint64(_jcoStrictNumericContext, v0_3), enum1, toUint64(_jcoStrictNumericContext, v2_0), toUint64(_jcoStrictNumericContext, v2_1), toUint64(_jcoStrictNumericContext, v2_2), toUint64(_jcoStrictNumericContext, v2_3), enum3);
		} catch (err) {
			if (typeof WebAssembly.Exception === "function" && err instanceof WebAssembly.Exception) err = new WebAssemblyRuntimeError("wasm trap: uncaught exception propagated out of component", { cause: err });
			getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).markTrapped(err);
			throw err;
		}
		let enum4;
		switch (ret) {
			case 0:
				enum4 = "less";
				break;
			case 1:
				enum4 = "equal";
				break;
			case 2:
				enum4 = "greater";
				break;
			default: throw new TypeError("invalid discriminant specified for Ordering");
		}
		if (_jcoSyncCallFailure !== null) throw _jcoSyncCallFailure.error;
		if (STORE_TRAP.stopped) throw STORE_TRAP.error;
		return enum4;
	} finally {
		_jcoSyncCallFailure = callerFailure;
	}
}
let numericsAddDecimal;
function addDecimal(arg0, arg1) {
	const callerFailure = _jcoSyncCallFailure;
	_jcoSyncCallFailure = null;
	try {
		getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).throwIfTrapped();
		var { r0: v0_0, r1: v0_1, r2: v0_2, r3: v0_3, sign: v0_4 } = arg0;
		var val1 = v0_4;
		let enum1;
		switch (val1) {
			case "plus":
				enum1 = 0;
				break;
			case "minus":
				enum1 = 1;
				break;
			default:
				if (v0_4 instanceof Error) console.error(v0_4);
				throw new TypeError(`"${val1}" is not one of the cases of sign`);
		}
		var { r0: v2_0, r1: v2_1, r2: v2_2, r3: v2_3, sign: v2_4 } = arg1;
		var val3 = v2_4;
		let enum3;
		switch (val3) {
			case "plus":
				enum3 = 0;
				break;
			case "minus":
				enum3 = 1;
				break;
			default:
				if (v2_4 instanceof Error) console.error(v2_4);
				throw new TypeError(`"${val3}" is not one of the cases of sign`);
		}
		let ret;
		try {
			ret = numericsAddDecimal(toUint64(_jcoStrictNumericContext, v0_0), toUint64(_jcoStrictNumericContext, v0_1), toUint64(_jcoStrictNumericContext, v0_2), toUint64(_jcoStrictNumericContext, v0_3), enum1, toUint64(_jcoStrictNumericContext, v2_0), toUint64(_jcoStrictNumericContext, v2_1), toUint64(_jcoStrictNumericContext, v2_2), toUint64(_jcoStrictNumericContext, v2_3), enum3);
		} catch (err) {
			if (typeof WebAssembly.Exception === "function" && err instanceof WebAssembly.Exception) err = new WebAssemblyRuntimeError("wasm trap: uncaught exception propagated out of component", { cause: err });
			getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).markTrapped(err);
			throw err;
		}
		let variant11;
		switch (dataView(_jcoDataViewCacheContext, memory0).getUint8(ret >>> 0, true)) {
			case 0: {
				let enum4;
				switch (dataView(_jcoDataViewCacheContext, memory0).getUint8((ret >>> 0) + 40, true)) {
					case 0:
						enum4 = "plus";
						break;
					case 1:
						enum4 = "minus";
						break;
					default: throw new TypeError("invalid discriminant specified for Sign");
				}
				variant11 = {
					tag: "ok",
					val: {
						r0: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 8, true))),
						r1: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 16, true))),
						r2: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 24, true))),
						r3: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 32, true))),
						sign: enum4
					}
				};
				break;
			}
			case 1: {
				let variant10;
				switch (dataView(_jcoDataViewCacheContext, memory0).getUint8((ret >>> 0) + 8, true)) {
					case 0:
						var ptr5 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len5 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer5 = memory0.buffer;
						if (ptr5 + len5 * 1 > buffer5.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant10 = {
							tag: "message",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer5, ptr5, len5))
						};
						break;
					case 1:
						var ptr6 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len6 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer6 = memory0.buffer;
						if (ptr6 + len6 * 1 > buffer6.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant10 = {
							tag: "overflow",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer6, ptr6, len6))
						};
						break;
					case 2:
						var ptr7 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len7 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer7 = memory0.buffer;
						if (ptr7 + len7 * 1 > buffer7.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant10 = {
							tag: "div-by-zero",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer7, ptr7, len7))
						};
						break;
					case 3:
						var ptr8 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len8 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer8 = memory0.buffer;
						if (ptr8 + len8 * 1 > buffer8.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant10 = {
							tag: "syntax",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer8, ptr8, len8))
						};
						break;
					case 4:
						var ptr9 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len9 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer9 = memory0.buffer;
						if (ptr9 + len9 * 1 > buffer9.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant10 = {
							tag: "validation",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer9, ptr9, len9))
						};
						break;
					default: throw new TypeError("invalid variant discriminant for NumericsError");
				}
				variant11 = {
					tag: "err",
					val: variant10
				};
				break;
			}
			default: throw new TypeError("invalid variant discriminant for expected");
		}
		const retCopy = variant11;
		if (_jcoSyncCallFailure !== null) throw _jcoSyncCallFailure.error;
		if (STORE_TRAP.stopped) throw STORE_TRAP.error;
		try {
			postReturn3(ret);
		} catch (err) {
			err = _postReturnTrap(_jcoComponentPostReturnTrapContext, 0, err);
			throw err;
		}
		if (typeof retCopy === "object" && retCopy.tag === "err") throw new ComponentError(retCopy.val);
		return retCopy.val;
	} finally {
		_jcoSyncCallFailure = callerFailure;
	}
}
let numericsSubDecimal;
function subDecimal(arg0, arg1) {
	const callerFailure = _jcoSyncCallFailure;
	_jcoSyncCallFailure = null;
	try {
		getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).throwIfTrapped();
		var { r0: v0_0, r1: v0_1, r2: v0_2, r3: v0_3, sign: v0_4 } = arg0;
		var val1 = v0_4;
		let enum1;
		switch (val1) {
			case "plus":
				enum1 = 0;
				break;
			case "minus":
				enum1 = 1;
				break;
			default:
				if (v0_4 instanceof Error) console.error(v0_4);
				throw new TypeError(`"${val1}" is not one of the cases of sign`);
		}
		var { r0: v2_0, r1: v2_1, r2: v2_2, r3: v2_3, sign: v2_4 } = arg1;
		var val3 = v2_4;
		let enum3;
		switch (val3) {
			case "plus":
				enum3 = 0;
				break;
			case "minus":
				enum3 = 1;
				break;
			default:
				if (v2_4 instanceof Error) console.error(v2_4);
				throw new TypeError(`"${val3}" is not one of the cases of sign`);
		}
		let ret;
		try {
			ret = numericsSubDecimal(toUint64(_jcoStrictNumericContext, v0_0), toUint64(_jcoStrictNumericContext, v0_1), toUint64(_jcoStrictNumericContext, v0_2), toUint64(_jcoStrictNumericContext, v0_3), enum1, toUint64(_jcoStrictNumericContext, v2_0), toUint64(_jcoStrictNumericContext, v2_1), toUint64(_jcoStrictNumericContext, v2_2), toUint64(_jcoStrictNumericContext, v2_3), enum3);
		} catch (err) {
			if (typeof WebAssembly.Exception === "function" && err instanceof WebAssembly.Exception) err = new WebAssemblyRuntimeError("wasm trap: uncaught exception propagated out of component", { cause: err });
			getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).markTrapped(err);
			throw err;
		}
		let variant11;
		switch (dataView(_jcoDataViewCacheContext, memory0).getUint8(ret >>> 0, true)) {
			case 0: {
				let enum4;
				switch (dataView(_jcoDataViewCacheContext, memory0).getUint8((ret >>> 0) + 40, true)) {
					case 0:
						enum4 = "plus";
						break;
					case 1:
						enum4 = "minus";
						break;
					default: throw new TypeError("invalid discriminant specified for Sign");
				}
				variant11 = {
					tag: "ok",
					val: {
						r0: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 8, true))),
						r1: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 16, true))),
						r2: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 24, true))),
						r3: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 32, true))),
						sign: enum4
					}
				};
				break;
			}
			case 1: {
				let variant10;
				switch (dataView(_jcoDataViewCacheContext, memory0).getUint8((ret >>> 0) + 8, true)) {
					case 0:
						var ptr5 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len5 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer5 = memory0.buffer;
						if (ptr5 + len5 * 1 > buffer5.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant10 = {
							tag: "message",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer5, ptr5, len5))
						};
						break;
					case 1:
						var ptr6 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len6 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer6 = memory0.buffer;
						if (ptr6 + len6 * 1 > buffer6.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant10 = {
							tag: "overflow",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer6, ptr6, len6))
						};
						break;
					case 2:
						var ptr7 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len7 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer7 = memory0.buffer;
						if (ptr7 + len7 * 1 > buffer7.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant10 = {
							tag: "div-by-zero",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer7, ptr7, len7))
						};
						break;
					case 3:
						var ptr8 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len8 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer8 = memory0.buffer;
						if (ptr8 + len8 * 1 > buffer8.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant10 = {
							tag: "syntax",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer8, ptr8, len8))
						};
						break;
					case 4:
						var ptr9 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len9 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer9 = memory0.buffer;
						if (ptr9 + len9 * 1 > buffer9.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant10 = {
							tag: "validation",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer9, ptr9, len9))
						};
						break;
					default: throw new TypeError("invalid variant discriminant for NumericsError");
				}
				variant11 = {
					tag: "err",
					val: variant10
				};
				break;
			}
			default: throw new TypeError("invalid variant discriminant for expected");
		}
		const retCopy = variant11;
		if (_jcoSyncCallFailure !== null) throw _jcoSyncCallFailure.error;
		if (STORE_TRAP.stopped) throw STORE_TRAP.error;
		try {
			postReturn3(ret);
		} catch (err) {
			err = _postReturnTrap(_jcoComponentPostReturnTrapContext, 0, err);
			throw err;
		}
		if (typeof retCopy === "object" && retCopy.tag === "err") throw new ComponentError(retCopy.val);
		return retCopy.val;
	} finally {
		_jcoSyncCallFailure = callerFailure;
	}
}
let numericsMulDecimal;
function mulDecimal(arg0, arg1) {
	const callerFailure = _jcoSyncCallFailure;
	_jcoSyncCallFailure = null;
	try {
		getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).throwIfTrapped();
		var { r0: v0_0, r1: v0_1, r2: v0_2, r3: v0_3, sign: v0_4 } = arg0;
		var val1 = v0_4;
		let enum1;
		switch (val1) {
			case "plus":
				enum1 = 0;
				break;
			case "minus":
				enum1 = 1;
				break;
			default:
				if (v0_4 instanceof Error) console.error(v0_4);
				throw new TypeError(`"${val1}" is not one of the cases of sign`);
		}
		var { r0: v2_0, r1: v2_1, r2: v2_2, r3: v2_3, sign: v2_4 } = arg1;
		var val3 = v2_4;
		let enum3;
		switch (val3) {
			case "plus":
				enum3 = 0;
				break;
			case "minus":
				enum3 = 1;
				break;
			default:
				if (v2_4 instanceof Error) console.error(v2_4);
				throw new TypeError(`"${val3}" is not one of the cases of sign`);
		}
		let ret;
		try {
			ret = numericsMulDecimal(toUint64(_jcoStrictNumericContext, v0_0), toUint64(_jcoStrictNumericContext, v0_1), toUint64(_jcoStrictNumericContext, v0_2), toUint64(_jcoStrictNumericContext, v0_3), enum1, toUint64(_jcoStrictNumericContext, v2_0), toUint64(_jcoStrictNumericContext, v2_1), toUint64(_jcoStrictNumericContext, v2_2), toUint64(_jcoStrictNumericContext, v2_3), enum3);
		} catch (err) {
			if (typeof WebAssembly.Exception === "function" && err instanceof WebAssembly.Exception) err = new WebAssemblyRuntimeError("wasm trap: uncaught exception propagated out of component", { cause: err });
			getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).markTrapped(err);
			throw err;
		}
		let variant11;
		switch (dataView(_jcoDataViewCacheContext, memory0).getUint8(ret >>> 0, true)) {
			case 0: {
				let enum4;
				switch (dataView(_jcoDataViewCacheContext, memory0).getUint8((ret >>> 0) + 40, true)) {
					case 0:
						enum4 = "plus";
						break;
					case 1:
						enum4 = "minus";
						break;
					default: throw new TypeError("invalid discriminant specified for Sign");
				}
				variant11 = {
					tag: "ok",
					val: {
						r0: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 8, true))),
						r1: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 16, true))),
						r2: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 24, true))),
						r3: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 32, true))),
						sign: enum4
					}
				};
				break;
			}
			case 1: {
				let variant10;
				switch (dataView(_jcoDataViewCacheContext, memory0).getUint8((ret >>> 0) + 8, true)) {
					case 0:
						var ptr5 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len5 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer5 = memory0.buffer;
						if (ptr5 + len5 * 1 > buffer5.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant10 = {
							tag: "message",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer5, ptr5, len5))
						};
						break;
					case 1:
						var ptr6 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len6 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer6 = memory0.buffer;
						if (ptr6 + len6 * 1 > buffer6.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant10 = {
							tag: "overflow",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer6, ptr6, len6))
						};
						break;
					case 2:
						var ptr7 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len7 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer7 = memory0.buffer;
						if (ptr7 + len7 * 1 > buffer7.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant10 = {
							tag: "div-by-zero",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer7, ptr7, len7))
						};
						break;
					case 3:
						var ptr8 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len8 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer8 = memory0.buffer;
						if (ptr8 + len8 * 1 > buffer8.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant10 = {
							tag: "syntax",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer8, ptr8, len8))
						};
						break;
					case 4:
						var ptr9 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len9 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer9 = memory0.buffer;
						if (ptr9 + len9 * 1 > buffer9.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant10 = {
							tag: "validation",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer9, ptr9, len9))
						};
						break;
					default: throw new TypeError("invalid variant discriminant for NumericsError");
				}
				variant11 = {
					tag: "err",
					val: variant10
				};
				break;
			}
			default: throw new TypeError("invalid variant discriminant for expected");
		}
		const retCopy = variant11;
		if (_jcoSyncCallFailure !== null) throw _jcoSyncCallFailure.error;
		if (STORE_TRAP.stopped) throw STORE_TRAP.error;
		try {
			postReturn3(ret);
		} catch (err) {
			err = _postReturnTrap(_jcoComponentPostReturnTrapContext, 0, err);
			throw err;
		}
		if (typeof retCopy === "object" && retCopy.tag === "err") throw new ComponentError(retCopy.val);
		return retCopy.val;
	} finally {
		_jcoSyncCallFailure = callerFailure;
	}
}
let numericsDivDecimal;
function divDecimal(arg0, arg1) {
	const callerFailure = _jcoSyncCallFailure;
	_jcoSyncCallFailure = null;
	try {
		getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).throwIfTrapped();
		var { r0: v0_0, r1: v0_1, r2: v0_2, r3: v0_3, sign: v0_4 } = arg0;
		var val1 = v0_4;
		let enum1;
		switch (val1) {
			case "plus":
				enum1 = 0;
				break;
			case "minus":
				enum1 = 1;
				break;
			default:
				if (v0_4 instanceof Error) console.error(v0_4);
				throw new TypeError(`"${val1}" is not one of the cases of sign`);
		}
		var { r0: v2_0, r1: v2_1, r2: v2_2, r3: v2_3, sign: v2_4 } = arg1;
		var val3 = v2_4;
		let enum3;
		switch (val3) {
			case "plus":
				enum3 = 0;
				break;
			case "minus":
				enum3 = 1;
				break;
			default:
				if (v2_4 instanceof Error) console.error(v2_4);
				throw new TypeError(`"${val3}" is not one of the cases of sign`);
		}
		let ret;
		try {
			ret = numericsDivDecimal(toUint64(_jcoStrictNumericContext, v0_0), toUint64(_jcoStrictNumericContext, v0_1), toUint64(_jcoStrictNumericContext, v0_2), toUint64(_jcoStrictNumericContext, v0_3), enum1, toUint64(_jcoStrictNumericContext, v2_0), toUint64(_jcoStrictNumericContext, v2_1), toUint64(_jcoStrictNumericContext, v2_2), toUint64(_jcoStrictNumericContext, v2_3), enum3);
		} catch (err) {
			if (typeof WebAssembly.Exception === "function" && err instanceof WebAssembly.Exception) err = new WebAssemblyRuntimeError("wasm trap: uncaught exception propagated out of component", { cause: err });
			getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).markTrapped(err);
			throw err;
		}
		let variant11;
		switch (dataView(_jcoDataViewCacheContext, memory0).getUint8(ret >>> 0, true)) {
			case 0: {
				let enum4;
				switch (dataView(_jcoDataViewCacheContext, memory0).getUint8((ret >>> 0) + 40, true)) {
					case 0:
						enum4 = "plus";
						break;
					case 1:
						enum4 = "minus";
						break;
					default: throw new TypeError("invalid discriminant specified for Sign");
				}
				variant11 = {
					tag: "ok",
					val: {
						r0: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 8, true))),
						r1: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 16, true))),
						r2: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 24, true))),
						r3: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 32, true))),
						sign: enum4
					}
				};
				break;
			}
			case 1: {
				let variant10;
				switch (dataView(_jcoDataViewCacheContext, memory0).getUint8((ret >>> 0) + 8, true)) {
					case 0:
						var ptr5 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len5 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer5 = memory0.buffer;
						if (ptr5 + len5 * 1 > buffer5.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant10 = {
							tag: "message",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer5, ptr5, len5))
						};
						break;
					case 1:
						var ptr6 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len6 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer6 = memory0.buffer;
						if (ptr6 + len6 * 1 > buffer6.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant10 = {
							tag: "overflow",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer6, ptr6, len6))
						};
						break;
					case 2:
						var ptr7 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len7 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer7 = memory0.buffer;
						if (ptr7 + len7 * 1 > buffer7.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant10 = {
							tag: "div-by-zero",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer7, ptr7, len7))
						};
						break;
					case 3:
						var ptr8 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len8 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer8 = memory0.buffer;
						if (ptr8 + len8 * 1 > buffer8.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant10 = {
							tag: "syntax",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer8, ptr8, len8))
						};
						break;
					case 4:
						var ptr9 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len9 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer9 = memory0.buffer;
						if (ptr9 + len9 * 1 > buffer9.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant10 = {
							tag: "validation",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer9, ptr9, len9))
						};
						break;
					default: throw new TypeError("invalid variant discriminant for NumericsError");
				}
				variant11 = {
					tag: "err",
					val: variant10
				};
				break;
			}
			default: throw new TypeError("invalid variant discriminant for expected");
		}
		const retCopy = variant11;
		if (_jcoSyncCallFailure !== null) throw _jcoSyncCallFailure.error;
		if (STORE_TRAP.stopped) throw STORE_TRAP.error;
		try {
			postReturn3(ret);
		} catch (err) {
			err = _postReturnTrap(_jcoComponentPostReturnTrapContext, 0, err);
			throw err;
		}
		if (typeof retCopy === "object" && retCopy.tag === "err") throw new ComponentError(retCopy.val);
		return retCopy.val;
	} finally {
		_jcoSyncCallFailure = callerFailure;
	}
}
let numericsLog10Decimal;
function log10Decimal(arg0) {
	const callerFailure = _jcoSyncCallFailure;
	_jcoSyncCallFailure = null;
	try {
		getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).throwIfTrapped();
		var { r0: v0_0, r1: v0_1, r2: v0_2, r3: v0_3, sign: v0_4 } = arg0;
		var val1 = v0_4;
		let enum1;
		switch (val1) {
			case "plus":
				enum1 = 0;
				break;
			case "minus":
				enum1 = 1;
				break;
			default:
				if (v0_4 instanceof Error) console.error(v0_4);
				throw new TypeError(`"${val1}" is not one of the cases of sign`);
		}
		let ret;
		try {
			ret = numericsLog10Decimal(toUint64(_jcoStrictNumericContext, v0_0), toUint64(_jcoStrictNumericContext, v0_1), toUint64(_jcoStrictNumericContext, v0_2), toUint64(_jcoStrictNumericContext, v0_3), enum1);
		} catch (err) {
			if (typeof WebAssembly.Exception === "function" && err instanceof WebAssembly.Exception) err = new WebAssemblyRuntimeError("wasm trap: uncaught exception propagated out of component", { cause: err });
			getOrCreateAsyncState(_jcoComponentStateLookupContext, 0).markTrapped(err);
			throw err;
		}
		let variant9;
		switch (dataView(_jcoDataViewCacheContext, memory0).getUint8(ret >>> 0, true)) {
			case 0: {
				let enum2;
				switch (dataView(_jcoDataViewCacheContext, memory0).getUint8((ret >>> 0) + 40, true)) {
					case 0:
						enum2 = "plus";
						break;
					case 1:
						enum2 = "minus";
						break;
					default: throw new TypeError("invalid discriminant specified for Sign");
				}
				variant9 = {
					tag: "ok",
					val: {
						r0: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 8, true))),
						r1: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 16, true))),
						r2: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 24, true))),
						r3: BigInt.asUintN(64, BigInt(dataView(_jcoDataViewCacheContext, memory0).getBigInt64((ret >>> 0) + 32, true))),
						sign: enum2
					}
				};
				break;
			}
			case 1: {
				let variant8;
				switch (dataView(_jcoDataViewCacheContext, memory0).getUint8((ret >>> 0) + 8, true)) {
					case 0:
						var ptr3 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len3 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer3 = memory0.buffer;
						if (ptr3 + len3 * 1 > buffer3.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant8 = {
							tag: "message",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer3, ptr3, len3))
						};
						break;
					case 1:
						var ptr4 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len4 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer4 = memory0.buffer;
						if (ptr4 + len4 * 1 > buffer4.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant8 = {
							tag: "overflow",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer4, ptr4, len4))
						};
						break;
					case 2:
						var ptr5 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len5 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer5 = memory0.buffer;
						if (ptr5 + len5 * 1 > buffer5.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant8 = {
							tag: "div-by-zero",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer5, ptr5, len5))
						};
						break;
					case 3:
						var ptr6 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len6 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer6 = memory0.buffer;
						if (ptr6 + len6 * 1 > buffer6.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant8 = {
							tag: "syntax",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer6, ptr6, len6))
						};
						break;
					case 4:
						var ptr7 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 12, true) >>> 0;
						var len7 = dataView(_jcoDataViewCacheContext, memory0).getUint32((ret >>> 0) + 16, true) >>> 0;
						var buffer7 = memory0.buffer;
						if (ptr7 + len7 * 1 > buffer7.byteLength) throw new WebAssemblyRuntimeError("string pointer/length out of bounds of memory");
						variant8 = {
							tag: "validation",
							val: _decodeUtf8(WebAssemblyRuntimeError, TEXT_DECODER_UTF8, new Uint8Array(buffer7, ptr7, len7))
						};
						break;
					default: throw new TypeError("invalid variant discriminant for NumericsError");
				}
				variant9 = {
					tag: "err",
					val: variant8
				};
				break;
			}
			default: throw new TypeError("invalid variant discriminant for expected");
		}
		const retCopy = variant9;
		if (_jcoSyncCallFailure !== null) throw _jcoSyncCallFailure.error;
		if (STORE_TRAP.stopped) throw STORE_TRAP.error;
		try {
			postReturn3(ret);
		} catch (err) {
			err = _postReturnTrap(_jcoComponentPostReturnTrapContext, 0, err);
			throw err;
		}
		if (typeof retCopy === "object" && retCopy.tag === "err") throw new ComponentError(retCopy.val);
		return retCopy.val;
	} finally {
		_jcoSyncCallFailure = callerFailure;
	}
}
const trampoline0 = (rep) => rscTableCreateOwn(HANDLE_INDEX_SPACES, handleTable0, rep);
await (async () => {
	try {
		const module0 = fetchCompile(_jcoFetchCompileContext, new URL("./kontor-sdk.core.wasm", import.meta.url));
		Promise.resolve(module0).catch(() => {});
		const module1 = base64Compile(_jcoBase64CompileContext, "AGFzbQEAAAABBQFgAX8AAwIBAAQFAXABAQEHEAIBMAAACCRpbXBvcnRzAQAKCwEJACAAQQARAAALAC8JcHJvZHVjZXJzAQxwcm9jZXNzZWQtYnkBDXdpdC1jb21wb25lbnQHMC4yNjIuMAAnBG5hbWUAExJ3aXQtY29tcG9uZW50OnNoaW0BCwEACGR0b3Itd2l0");
		Promise.resolve(module1).catch(() => {});
		const module2 = base64Compile(_jcoBase64CompileContext, "AGFzbQEAAAABBQFgAX8AAh8CBmFjdHVhbAEwAAAEc2hpbQgkaW1wb3J0cwFwAQEBCQcBAEEACwEAAC8JcHJvZHVjZXJzAQxwcm9jZXNzZWQtYnkBDXdpdC1jb21wb25lbnQHMC4yNjIuMAAiBG5hbWUAFRR3aXQtY29tcG9uZW50OmZpeHVwcwEEAQABMA");
		Promise.resolve(module2).catch(() => {});
		const instanceFlags0 = new WebAssembly.Global({
			value: "i32",
			mutable: true
		}, 1);
		INSTANCE_FLAGS.set(0, instanceFlags0);
		({exports: exports0} = await instantiateCore(WebAssembly, await module1));
		({exports: exports1} = await instantiateCore(WebAssembly, await module0, {
			__proto__: null,
			["[export]root:component/wit-codec"]: {
				__proto__: null,
				["[resource-new]wit"]: Object.assign(_guardTrap(_jcoComponentRecordTrapContext, 0, _guardMayLeave(_jcoComponentMayLeaveContext, 0, trampoline0), true), { _jcoMaySuspend: false })
			}
		}));
		({exports: exports2} = await instantiateCore(WebAssembly, await module2, {
			__proto__: null,
			["actual"]: {
				__proto__: null,
				["0"]: Object.assign(exports1["root:component/wit-codec#[dtor]wit"], { _jcoMaySuspend: false })
			},
			["shim"]: {
				__proto__: null,
				["$imports"]: exports0.$imports
			}
		}));
		memory0 = exports1.memory;
		realloc0 = guardCannotLeave(_jcoThreadLookupContext, 0, (oldPtr, oldSize, align, newSize) => exports1.cabi_realloc(oldPtr, oldSize, align, newSize) >>> 0, true);
		let hasJspi = false;
		try {
			hasJspi = typeof WebAssembly !== "undefined" && typeof WebAssembly.promising === "function";
		} catch {}
		if (hasJspi) try {
			guardCannotLeave(_jcoThreadLookupContext, 0, WebAssembly.promising(exports1.cabi_realloc), true);
		} catch (err) {}
		postReturn0 = guardCannotLeave(_jcoThreadLookupContext, 0, exports1["cabi_post_aggregate-signing-message"], false);
		if (hasJspi) try {
			guardCannotLeave(_jcoThreadLookupContext, 0, WebAssembly.promising(exports1["cabi_post_aggregate-signing-message"]), false);
		} catch (err) {}
		postReturn1 = guardCannotLeave(_jcoThreadLookupContext, 0, exports1["cabi_post_bls-verify"], false);
		if (hasJspi) try {
			guardCannotLeave(_jcoThreadLookupContext, 0, WebAssembly.promising(exports1["cabi_post_bls-verify"]), false);
		} catch (err) {}
		postReturn2 = guardCannotLeave(_jcoThreadLookupContext, 0, exports1["cabi_post_validate-wit"], false);
		if (hasJspi) try {
			guardCannotLeave(_jcoThreadLookupContext, 0, WebAssembly.promising(exports1["cabi_post_validate-wit"]), false);
		} catch (err) {}
		postReturn3 = guardCannotLeave(_jcoThreadLookupContext, 0, exports1["cabi_post_root:component/numerics#add-decimal"], false);
		if (hasJspi) try {
			guardCannotLeave(_jcoThreadLookupContext, 0, WebAssembly.promising(exports1["cabi_post_root:component/numerics#add-decimal"]), false);
		} catch (err) {}
		postReturn4 = guardCannotLeave(_jcoThreadLookupContext, 0, exports1["cabi_post_root:component/numerics#decimal-to-string"], false);
		if (hasJspi) try {
			guardCannotLeave(_jcoThreadLookupContext, 0, WebAssembly.promising(exports1["cabi_post_root:component/numerics#decimal-to-string"]), false);
		} catch (err) {}
		postReturn5 = guardCannotLeave(_jcoThreadLookupContext, 0, exports1["cabi_post_root:component/numerics#eq-decimal"], false);
		if (hasJspi) try {
			guardCannotLeave(_jcoThreadLookupContext, 0, WebAssembly.promising(exports1["cabi_post_root:component/numerics#eq-decimal"]), false);
		} catch (err) {}
		exports1SerializeInst = exports1["serialize-inst"];
		exports1DeserializeInst = exports1["deserialize-inst"];
		exports1BlsSecretKeyGen = exports1["bls-secret-key-gen"];
		exports1BlsSecretFromSeedEip2333 = exports1["bls-secret-from-seed-eip2333"];
		exports1BlsPubkeyFromSecret = exports1["bls-pubkey-from-secret"];
		exports1BlsSign = exports1["bls-sign"];
		exports1BlsVerify = exports1["bls-verify"];
		exports1AggregateSigningMessage = exports1["aggregate-signing-message"];
		exports1BlsAggregateSignatures = exports1["bls-aggregate-signatures"];
		exports1ValidateWit = exports1["validate-wit"];
		witCodecConstructorWit = exports1["root:component/wit-codec#[constructor]wit"];
		witCodecMethodWitEncodeCall = exports1["root:component/wit-codec#[method]wit.encode-call"];
		witCodecMethodWitDecodeResult = exports1["root:component/wit-codec#[method]wit.decode-result"];
		witCodecMethodWitParse = exports1["root:component/wit-codec#[method]wit.parse"];
		numericsU64ToInteger = exports1["root:component/numerics#u64-to-integer"];
		numericsS64ToInteger = exports1["root:component/numerics#s64-to-integer"];
		numericsStringToInteger = exports1["root:component/numerics#string-to-integer"];
		numericsIntegerToString = exports1["root:component/numerics#integer-to-string"];
		numericsEqInteger = exports1["root:component/numerics#eq-integer"];
		numericsCmpInteger = exports1["root:component/numerics#cmp-integer"];
		numericsAddInteger = exports1["root:component/numerics#add-integer"];
		numericsSubInteger = exports1["root:component/numerics#sub-integer"];
		numericsMulInteger = exports1["root:component/numerics#mul-integer"];
		numericsDivInteger = exports1["root:component/numerics#div-integer"];
		numericsMulAddDivRemInteger = exports1["root:component/numerics#mul-add-div-rem-integer"];
		numericsSqrtInteger = exports1["root:component/numerics#sqrt-integer"];
		numericsIntegerToDecimal = exports1["root:component/numerics#integer-to-decimal"];
		numericsDecimalToInteger = exports1["root:component/numerics#decimal-to-integer"];
		numericsU64ToDecimal = exports1["root:component/numerics#u64-to-decimal"];
		numericsS64ToDecimal = exports1["root:component/numerics#s64-to-decimal"];
		numericsF64ToDecimal = exports1["root:component/numerics#f64-to-decimal"];
		numericsStringToDecimal = exports1["root:component/numerics#string-to-decimal"];
		numericsDecimalToString = exports1["root:component/numerics#decimal-to-string"];
		numericsEqDecimal = exports1["root:component/numerics#eq-decimal"];
		numericsCmpDecimal = exports1["root:component/numerics#cmp-decimal"];
		numericsAddDecimal = exports1["root:component/numerics#add-decimal"];
		numericsSubDecimal = exports1["root:component/numerics#sub-decimal"];
		numericsMulDecimal = exports1["root:component/numerics#mul-decimal"];
		numericsDivDecimal = exports1["root:component/numerics#div-decimal"];
		numericsLog10Decimal = exports1["root:component/numerics#log10-decimal"];
	} catch (e) {
		if (typeof WebAssembly !== "undefined" && typeof WebAssembly.SuspendError === "function" && e instanceof WebAssembly.SuspendError) throw new WebAssembly.RuntimeError("cannot block a synchronous task before returning");
		throw e;
	}
})();
const numerics = {
	addDecimal,
	addInteger,
	cmpDecimal,
	cmpInteger,
	decimalToInteger,
	decimalToString,
	divDecimal,
	divInteger,
	eqDecimal,
	eqInteger,
	f64ToDecimal,
	integerToDecimal,
	integerToString,
	log10Decimal,
	mulAddDivRemInteger,
	mulDecimal,
	mulInteger,
	s64ToDecimal,
	s64ToInteger,
	sqrtInteger,
	stringToDecimal,
	stringToInteger,
	subDecimal,
	subInteger,
	u64ToDecimal,
	u64ToInteger
};
const witCodec = { Wit };
export { numerics, witCodec, aggregateSigningMessage, blsAggregateSignatures, blsPubkeyFromSecret, blsSecretFromSeedEip2333, blsSecretKeyGen, blsSign, blsVerify, deserializeInst, numerics as "root:component/numerics", witCodec as "root:component/wit-codec", serializeInst, validateWit };
export const _util = {
	stop: _stopInstance.bind(void 0, _jcoComponentStopContext),
	whenIdle: _whenIdle.bind(void 0, _jcoComponentIdleContext),
	isComponentError: (value) => value instanceof ComponentError
};
